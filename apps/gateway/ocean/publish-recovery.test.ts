import assert from 'node:assert/strict'
import { test } from 'node:test'
import { getOceanConfig, type Nautilus } from '@deltadao/nautilus'
import { Datatoken, FixedRateExchange, getOceanArtifactsAddressesByChainId } from '@oceanprotocol/lib'
import { AbiCoder, getAddress, ZeroHash } from 'ethers'
import type { CreateJobRequest, GatewayConfig, JobRecord } from '../contracts.js'
import type { NautilusService } from './nautilus.provider.js'
import { OceanExecutors } from './ocean.executors.js'
import { OceanTools } from './ocean.tools.js'

test('fixed-price recovery checks and completes the publication on its original plain exchange', async (t) => {
  const chainId = 11155420
  const config = getOceanConfig(chainId)!
  const { FixedPrice, EnterpriseFeeCollector } = getOceanArtifactsAddressesByChainId(chainId)
  assert.notEqual(getAddress(config.fixedRateExchangeAddress!), getAddress(FixedPrice))
  const publisher = '0x' + '1'.repeat(40)
  const nft = '0x' + '2'.repeat(40)
  const datatoken = '0x' + '3'.repeat(40)
  const baseToken = '0x' + '4'.repeat(40)
  let tokens: string[] = [datatoken]
  const signer = { call: async ({ to }: { to: string }) => {
    if (getAddress(to) === getAddress(EnterpriseFeeCollector)) return AbiCoder.defaultAbiCoder().encode(['bool'], [false])
    assert.equal(to, nft)
    return AbiCoder.defaultAbiCoder().encode(['address[]'], [tokens])
  } }
  t.mock.method(Datatoken.prototype, 'getId', async () => 2)
  t.mock.method(Datatoken.prototype, 'getFixedRates', async (dt: string) => {
    assert.equal(dt, datatoken)
    return [{ contractAddress: FixedPrice, exchangeId: ZeroHash }]
  })
  t.mock.method(Datatoken.prototype, 'getDispensers', async () => [])
  t.mock.method(Datatoken.prototype, 'getPublishingMarketFee', async () => ({}))
  // Only the exchange address comes from the existing pricing. completePublish must
  // still receive the requested token, rate and owner so it can reject any mismatch.
  t.mock.method(FixedRateExchange.prototype, 'getExchange', async () => ({
    active: true, baseToken: '0x' + '5'.repeat(40), btDecimals: 18, fixedRate: '7', exchangeOwner: nft
  }))
  const nautilus = {
    getOceanConfig: () => config, getSigner: () => signer,
    completePublish: async (target: string, asset: Parameters<Nautilus['completePublish']>[1]) => {
      assert.equal(target, nft)
      assert.equal(asset.owner, publisher)
      const params = asset.ddo.services[0].pricing?.freCreationParams
      assert.ok(params)
      assert.equal(params.fixedRateAddress, getAddress(FixedPrice))
      assert.equal(params.baseTokenAddress, baseToken)
      assert.equal(params.fixedRate, '2.5')
      throw new Error('checked recovery pricing')
    }
  }
  const provider = {
    get: async () => nautilus, walletAddress: async () => publisher,
    paymentToken: async () => ({ address: baseToken, decimals: 6, symbol: 'TOKEN' }),
    preflightDdoSigning: async () => {}
  } as unknown as NautilusService
  const endpoint = 'https://node.example'
  const gateway = { OCEAN_NODE_URL: endpoint, TRUSTED_NODES: [endpoint] } as GatewayConfig
  const requests: CreateJobRequest[] = []
  const queue = { create: async (job: CreateJobRequest) => {
    requests.push(job)
    return { jobId: 'job' }
  } }
  let original: Record<string, unknown>
  const db = { db: { select: () => ({ from: () => ({ where: () => ({ limit: async () => [original] }) }) }) } }
  const tool = new OceanTools(gateway, provider, queue as never, undefined!, undefined!, db as never)
    .definitions().find(entry => entry.name === 'publish_asset')!
  const input = tool.input.parse({
    name: 'Weather', author: 'Organisation', description: 'Dataset', license: 'CC0',
    allowedAddresses: [publisher], file: { url: 'https://data.example/file' },
    pricing: { type: 'fixed', price: '2.5' }, timeoutSeconds: 600, serviceType: 'access'
  })
  original = {
    input, confirmedAt: new Date(), wallet: publisher,
    error: `publish incomplete: NFT ${nft} was created (datatokens: ${datatoken}).`
  }
  const ctx = { requestId: 'test', principal: { sub: 'sub', username: 'admin', clientId: 'client', roles: [] } }
  const recovery = { ...input, resumeFromJobId: '00000000-0000-4000-8000-000000000001' }
  await tool.handler(recovery, ctx)
  const executor = new OceanExecutors(gateway, provider, undefined!, undefined!, undefined!, undefined!, undefined!, undefined!)
    .executors().find(entry => entry.kind === 'publish_asset')!
  await assert.rejects(() => executor.execute({ input: requests[0].input } as JobRecord, {
    onBehalfOf: ctx.principal, requestId: ctx.requestId, signal: new AbortController().signal, checkSpend: async () => {}
  }), /checked recovery pricing/)

  // Recovery without a minted datatoken checks the current default like a fresh publish.
  tokens = []
  await assert.rejects(() => tool.handler(recovery, ctx), /not allowed by the EnterpriseFeeCollector/)
  assert.equal(requests.length, 1)
})
