import assert from 'node:assert/strict'
import { test } from 'node:test'
import { freeCompute, type ComputeContext } from '@deltadao/nautilus'

test('free compute attaches the order for each published input and refuses an escrow quote', async () => {
  const datasets = { did: 'did:ope:dataset', token: '0x' + '1'.repeat(40), order: '0x' + '3'.repeat(64) }
  const algorithm = { did: 'did:ope:algorithm', token: '0x' + '2'.repeat(40), order: '0x' + '4'.repeat(64) }
  let payment: object | null = null
  let starts = 0
  const context = {
    signer: { getAddress: async () => '0x' + '5'.repeat(40) },
    chainConfig: {},
    policySessions: { resolveSession: async () => null },
    node: {
      resolve: async (id: string) => ({
        id, version: '4.1.0', metadata: {},
        services: [{ id: 'service', type: 'compute', datatokenAddress: id === datasets.did ? datasets.token : algorithm.token }]
      }),
      getComputeEnvironments: async () => [{ id: 'env', consumerAddress: '0x' + '6'.repeat(40), free: { maxJobDuration: 60, resources: [] } }],
      initializeCompute: async (input: { paymentToken?: string }) => {
        assert.equal(input.paymentToken, undefined)
        return {
          payment, datasets: [{ datatoken: datasets.token, validOrder: datasets.order }],
          algorithm: { datatoken: algorithm.token, validOrder: algorithm.order }
        }
      },
      freeComputeStart: async (input: { datasets: { transferTxId: string }[], algorithm: { transferTxId: string } }) => {
        assert.equal(input.datasets[0].transferTxId, datasets.order)
        assert.equal(input.algorithm.transferTxId, algorithm.order)
        starts++
        return [{ jobId: 'test-job' }]
      }
    }
  } as unknown as ComputeContext
  const input = { dataset: { did: datasets.did }, algorithm: { did: algorithm.did }, computeEnv: 'env', orderFreeInputs: true }
  const result = await freeCompute(input, context)
  assert.equal(result.orders?.[algorithm.did + '#service'], algorithm.order)
  payment = { amount: '1' }
  await assert.rejects(() => freeCompute(input, context), /refused an escrow quote/)
  assert.equal(starts, 1)
})
