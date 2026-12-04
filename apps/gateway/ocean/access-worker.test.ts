import assert from 'node:assert/strict'
import { test } from 'node:test'
import { access, type AccessConfig, type AccessContext } from '@deltadao/nautilus'
import { Datatoken } from '@oceanprotocol/lib'
import { toBeHex, ZeroAddress, ZeroHash } from 'ethers'
import type { GatewayConfig, JobRecord } from '../contracts.js'
import type { NautilusService } from './nautilus.provider.js'
import { OceanExecutors } from './ocean.executors.js'

for (const fresh of [false, true]) {
  test(`one access session checks the planned ${fresh ? 'publish fee' : 'zero-cost reuse'} before settlement`, async (t) => {
    const events: string[] = []
    const endpoint = 'https://node.test'
    const asset = {
      id: 'did:ope:dataset', version: '4.1.0', metadata: {},
      services: [{ id: 'service', type: 'access', serviceEndpoint: endpoint, datatokenAddress: ZeroAddress }]
    }
    t.mock.method(Datatoken.prototype, 'getId', async () => 2)
    t.mock.method(Datatoken.prototype, 'getFixedRates', async () => [])
    const paymentToken = '0x' + '1'.repeat(40)
    // The datatoken lists the config's dispenser: nautilus 2.0.0-beta.6 reads and orders on
    // the dispenser the datatoken names, and only on a known one.
    t.mock.method(Datatoken.prototype, 'getDispensers', async () => [paymentToken])
    let priceReads = 0
    t.mock.method(Datatoken.prototype, 'getPublishingMarketFee', async () => ({
      // The fee goes up between the worker's initial read and settlement planning.
      publishMarketFeeAmount: ++priceReads > 1 && fresh ? '17' : '0',
      publishMarketFeeToken: paymentToken, publishMarketFeeAddress: paymentToken
    }))
    const serviceNode = {
      initialize: async (_did: string, _serviceId: string, options: { policyServer: unknown }) => {
        events.push('initialize')
        assert.deepEqual(options.policyServer, { sessionId: 'verified' })
        return fresh ? { providerFee: {
          providerFeeAmount: '0', providerFeeToken: ZeroAddress, providerFeeAddress: ZeroAddress,
          validUntil: 0, providerData: '0x', v: 0, r: ZeroHash, s: ZeroHash
        } } : { validOrder: ZeroHash }
      },
      getDownloadUrl: async () => events.push('download')
    }
    const context = {
      signer: { getAddress: async () => ZeroAddress, call: async () => toBeHex(18, 32) },
      chainConfig: { chainId: 1, dispenserAddress: paymentToken },
      node: { resolve: async () => asset, forEndpoint: () => serviceNode },
      policySessions: { resolveSession: async () => {
        events.push('present')
        return { protocol: 'ssi', payload: { sessionId: 'verified' } }
      } }
    } as unknown as AccessContext
    const provider = { get: async () => ({
      getAsset: async () => asset, getSigner: () => context.signer, getOceanConfig: () => context.chainConfig,
      access: (options: AccessConfig) => access(options, context)
    }) } as unknown as NautilusService
    const executor = new OceanExecutors(
      { TRUSTED_NODES: [endpoint], PAYMENT_TOKEN: paymentToken } as GatewayConfig, provider,
      undefined!, undefined!, undefined!, undefined!, undefined!, undefined!
    ).executors().find((entry) => entry.kind === 'access_asset')!
    const job = { input: { did: asset.id, serviceId: 'service' }, spendEstimate: '0' } as unknown as JobRecord
    await assert.rejects(() => executor.execute(job, {
      requestId: 'test', onBehalfOf: { sub: 'sub', username: 'test' },
      signal: new AbortController().signal,
      checkSpend: async (actual) => {
        events.push('spend')
        assert.equal(actual, fresh ? '17' : '0')
        throw new Error('spend refused')
      }
    }), /spend refused/)
    assert.deepEqual(events, ['present', 'initialize', 'spend'])
  })
}
