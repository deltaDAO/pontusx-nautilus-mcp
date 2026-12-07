import assert from 'node:assert/strict'
import { test } from 'node:test'
import { access, type AccessConfig, type AccessContext } from '@deltadao/nautilus'
import { ConfigHelper, Datatoken } from '@oceanprotocol/lib'
import { Interface, toBeHex, ZeroAddress, ZeroHash } from 'ethers'
import type { GatewayConfig, JobRecord } from '../contracts.js'
import type { NautilusService } from './nautilus.provider.js'
import { OceanExecutors } from './ocean.executors.js'

const chainId = 11155420
const chainConfig = new ConfigHelper().getConfig(chainId)
const dispenser = '0x' + '2'.repeat(40)
const router = new Interface(['function isDispenserContract(address) view returns (bool)'])

for (const { name, fresh, fee, placeOrder } of [
  { name: 'refuses a zero-cost reuse before settlement', fresh: false, fee: '0', placeOrder: false },
  { name: 'checks the latest publish fee before ordering', fresh: true, fee: '17', placeOrder: false },
  { name: 'orders from the listed dispenser after spend approval', fresh: true, fee: '0', placeOrder: true }
]) {
  test(`access worker ${name}`, async (t) => {
    const events: string[] = []
    const endpoint = 'https://node.test'
    const asset = {
      id: 'did:ope:dataset', version: '4.1.0', metadata: {},
      services: [{ id: 'service', type: 'access', serviceEndpoint: endpoint, datatokenAddress: ZeroAddress }]
    }
    t.mock.method(Datatoken.prototype, 'getId', async () => 2)
    t.mock.method(Datatoken.prototype, 'getFixedRates', async () => [])
    const paymentToken = '0x' + '1'.repeat(40)
    assert.notEqual(chainConfig.dispenserAddress, dispenser)
    const order = t.mock.method(Datatoken.prototype, 'buyFromDispenserAndOrder', async () => {
      events.push('order')
      throw new Error('order observed')
    })
    t.mock.method(Datatoken.prototype, 'getDispensers', async () => [dispenser])
    let priceReads = 0
    t.mock.method(Datatoken.prototype, 'getPublishingMarketFee', async () => ({
      // The fee goes up between the worker's initial read and settlement planning.
      publishMarketFeeAmount: ++priceReads > 1 ? fee : '0',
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
      signer: {
        getAddress: async () => ZeroAddress,
        call: async ({ to, data }: { to: string; data: string }) => {
          if (to === chainConfig.routerFactoryAddress) {
            assert.equal(data, router.encodeFunctionData('isDispenserContract', [dispenser]))
            return router.encodeFunctionResult('isDispenserContract', [true])
          }
          return toBeHex(18, 32)
        }
      },
      chainConfig,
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
        assert.equal(actual, fee)
        if (!placeOrder) throw new Error('spend refused')
      }
    }), placeOrder ? /order observed/ : /spend refused/)
    assert.deepEqual(events, placeOrder ? ['present', 'initialize', 'spend', 'order'] : ['present', 'initialize', 'spend'])
    if (placeOrder) assert.equal(order.mock.calls[0].arguments[2], dispenser)
  })
}
