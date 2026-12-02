import assert from 'node:assert/strict'
import { test } from 'node:test'
import { freeCompute, type ComputeContext, type FreeComputeConfig } from '@deltadao/nautilus'
import { Datatoken } from '@oceanprotocol/lib'
import { ZeroAddress, ZeroHash } from 'ethers'
import type { CreateJobRequest, GatewayConfig, JobRecord, JobService } from '../contracts.js'
import type { NautilusService } from './nautilus.provider.js'
import { OceanExecutors } from './ocean.executors.js'
import { OceanTools } from './ocean.tools.js'

test('free compute confirms both orders, then the worker places both fresh orders for the environment', async (t) => {
  const endpoint = 'https://node.test'
  const dataset = { did: 'did:ope:dataset', token: '0x' + '1'.repeat(40), hash: '0x' + 'a'.repeat(64) }
  const algorithm = { did: 'did:ope:algorithm', token: '0x' + '2'.repeat(40), hash: '0x' + 'b'.repeat(64) }
  const environment = { id: 'env', consumerAddress: '0x' + '3'.repeat(40), free: { maxJobDuration: 60, resources: [] } }
  const orders: string[] = []
  t.mock.method(Datatoken.prototype, 'getId', async () => 2)
  t.mock.method(Datatoken.prototype, 'getFixedRates', async () => [])
  t.mock.method(Datatoken.prototype, 'getDispensers', async () => [ZeroAddress])
  t.mock.method(Datatoken.prototype, 'getPublishingMarketFee', async () => ({ publishMarketFeeAmount: '0' }))
  t.mock.method(Datatoken.prototype, 'buyFromDispenserAndOrder', async (token: string, order: { consumer: string }) => {
    assert.equal(order.consumer, environment.consumerAddress)
    orders.push(token)
    return { wait: async () => ({ hash: token === dataset.token ? dataset.hash : algorithm.hash }) }
  })
  const assetOf = (did: string) => ({
    id: did, version: '4.1.0', metadata: { name: did },
    services: [{
      id: did === dataset.did ? 'ds' : 'algo', type: did === dataset.did ? 'compute' : 'access',
      datatokenAddress: did === dataset.did ? dataset.token : algorithm.token, serviceEndpoint: endpoint
    }]
  })
  const getComputeEnvironments = async () => [environment, { id: 'paid-only' }]
  const providerFee = {
    providerFeeAmount: '0', providerFeeToken: ZeroAddress, providerFeeAddress: ZeroAddress,
    validUntil: 0, providerData: '0x', v: 0, r: ZeroHash, s: ZeroHash
  }
  const signal = new AbortController().signal
  let starts = 0
  const sdk = {
    signer: { getAddress: async () => ZeroAddress },
    chainConfig: { chainId: 1, dispenserAddress: ZeroAddress },
    policySessions: { resolveSession: async () => null },
    node: {
      resolve: async (did: string) => assetOf(did), getComputeEnvironments,
      initializeCompute: async () => ({
        datasets: [{ datatoken: dataset.token, providerFee }], algorithm: { datatoken: algorithm.token, providerFee }
      }),
      freeComputeStart: async (request: {
        datasets: { transferTxId: string }[], algorithm: { transferTxId: string }, signal: AbortSignal
      }) => {
        assert.equal(request.datasets[0].transferTxId, dataset.hash)
        assert.equal(request.algorithm.transferTxId, algorithm.hash)
        assert.equal(request.signal, signal)
        starts++
        return [{ jobId: 'job' }]
      }
    }
  } as unknown as ComputeContext
  const provider = {
    get: async () => ({
      getAsset: assetOf, getComputeEnvironments, getOceanConfig: () => sdk.chainConfig, getSigner: () => sdk.signer,
      freeCompute: (options: FreeComputeConfig) => freeCompute(options, sdk)
    }),
    walletAddress: async () => ZeroAddress, estimateFreeOrderGas: async () => '0.001 ETH'
  } as unknown as NautilusService
  const jobs: CreateJobRequest[] = []
  const queue = { create: async (job: CreateJobRequest) => {
    jobs.push(job)
    return { confirmUrl: 'https://gateway.test/confirm', jobId: 'test-job', existing: false }
  } } as JobService
  const config = { TRUSTED_NODES: [endpoint] } as GatewayConfig
  const tool = new OceanTools(config, provider, queue, undefined!, undefined!, undefined!)
    .definitions().find((entry) => entry.name === 'start_compute')!
  const principal = { sub: 'sub', username: 'name', clientId: 'client', roles: [] }
  const request = { datasetDid: dataset.did, algorithmDid: algorithm.did, free: true, computeEnv: 'env' }
  const run = (options = {}) => tool.handler({ ...request, ...options }, { principal, requestId: 'request' })
  for (const invalid of [{ computeEnv: undefined }, { maxNodeFees: '0' }, { maxJobDurationSeconds: 60 }])
    await assert.rejects(() => run(invalid), /free compute requires computeEnv/)
  await assert.rejects(() => run({ computeEnv: 'paid-only' }), /does not advertise free compute/)
  assert.equal(jobs.length, 0)
  assert.equal((await run()).kind, 'url-elicitation')
  assert.equal(jobs.length, 1)
  assert.deepEqual(orders, [])
  const [approved] = jobs
  assert.equal(approved.spendEstimate, '0')
  assert.equal((approved.summary.cost as { networkGasEstimate: string }).networkGasEstimate, '0.001 ETH')
  assert.equal(approved.input.datasetServiceId, 'ds')
  assert.equal(approved.input.algorithmServiceId, 'algo')
  const executor = new OceanExecutors(config, provider, undefined!, undefined!, undefined!, undefined!, undefined!, undefined!)
    .executors().find((entry) => entry.kind === 'start_compute')!
  const context = {
    signal, requestId: 'request', onBehalfOf: principal, checkSpend: async (total: string) => assert.equal(total, '0')
  }
  const job = { ...approved, id: 'test-job', wallet: ZeroAddress, requestedBySub: 'sub', requestedByUsername: 'name', clientId: 'client' }
  for (const marker of ['orderFreeInputs', 'freeOrderGasQuoted']) {
    const oldInput = { ...approved.input }
    delete oldInput[marker]
    await assert.rejects(() => executor.execute({ ...job, input: oldInput }, context), /new confirmation/)
  }
  assert.deepEqual(orders, [])
  const result = await executor.execute(job satisfies JobRecord, context)
  assert.deepEqual(orders, [dataset.token, algorithm.token])
  assert.deepEqual(result.txHashes, [dataset.hash, algorithm.hash])
  assert.equal(starts, 1)
})
