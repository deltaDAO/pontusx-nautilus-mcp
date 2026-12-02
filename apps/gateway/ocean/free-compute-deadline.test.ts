import assert from 'node:assert/strict'
import { test } from 'node:test'
import { freeCompute, type ComputeContext } from '@deltadao/nautilus'
import { Datatoken, Dispenser } from '@oceanprotocol/lib'
import { ZeroAddress, ZeroHash } from 'ethers'

test('a deadline during the dispense receipt stops the second transaction of a fresh order', async (t) => {
  const controller = new AbortController()
  const calls: string[] = []
  const dispenser = '0x' + '1'.repeat(40)
  t.mock.method(Datatoken.prototype, 'getId', async () => 1)
  t.mock.method(Datatoken.prototype, 'getFixedRates', async () => [])
  t.mock.method(Datatoken.prototype, 'getDispensers', async () => [dispenser])
  t.mock.method(Datatoken.prototype, 'getPublishingMarketFee', async () => ({ publishMarketFeeAmount: '0' }))
  t.mock.method(Dispenser.prototype, 'dispense', async () => ({
    wait: async () => {
      calls.push('dispense')
      controller.abort(new Error('worker deadline'))
      return { hash: ZeroHash }
    }
  }))
  t.mock.method(Datatoken.prototype, 'startOrder', async () => calls.push('order'))
  const providerFee = {
    providerFeeAmount: '0', providerFeeToken: ZeroAddress, providerFeeAddress: ZeroAddress,
    validUntil: 0, providerData: '0x', v: 0, r: ZeroHash, s: ZeroHash
  }
  const datasetToken = '0x' + '2'.repeat(40)
  const algorithmToken = '0x' + '3'.repeat(40)
  const context = {
    signer: { getAddress: async () => ZeroAddress },
    chainConfig: { chainId: 1, dispenserAddress: dispenser },
    policySessions: { resolveSession: async () => null },
    node: {
      resolve: async (id: string) => ({
        id, version: '4.1.0', metadata: {},
        services: [{ id: 'service', type: 'compute', datatokenAddress: id === 'did:ope:dataset' ? datasetToken : algorithmToken }]
      }),
      getComputeEnvironments: async () => [{ id: 'env', consumerAddress: ZeroAddress, free: { maxJobDuration: 60, resources: [] } }],
      initializeCompute: async () => ({
        datasets: [{ datatoken: datasetToken, providerFee }],
        algorithm: { datatoken: algorithmToken, providerFee }
      }),
      freeComputeStart: async () => calls.push('start')
    }
  } as unknown as ComputeContext
  const config = {
    dataset: { did: 'did:ope:dataset' }, algorithm: { did: 'did:ope:algorithm' }, computeEnv: 'env',
    orderFreeInputs: true, signal: controller.signal
  }
  await assert.rejects(() => freeCompute(config, context), /worker deadline/)
  assert.deepEqual(calls, ['dispense'])
})
