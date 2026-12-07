import assert from 'node:assert/strict'
import { test } from 'node:test'
import { Nautilus } from '@deltadao/nautilus'
import { ConfigHelper, Datatoken, FixedRateExchange } from '@oceanprotocol/lib'
import { ZeroHash } from 'ethers'
import type { JobRecord } from '../contracts.js'
import type { NautilusService } from './nautilus.provider.js'
import { priceService } from './ocean-helpers.js'
import { OceanExecutors } from './ocean.executors.js'

test('the gateway quotes and reprices an existing OP Sepolia service on its listed plain exchange', async (t) => {
  const chainId = 11155420
  const plain = new ConfigHelper().getConfig(chainId).fixedRateExchangeAddress!
  const signer = { provider: { getNetwork: async () => ({ chainId }) } }
  const nautilus = await Nautilus.create(signer as never, {
    config: { chainId, oceanNodeUri: 'https://node.example' }, nonceManagement: 'off'
  })
  assert.notEqual(plain.toLowerCase(), nautilus.getOceanConfig().fixedRateExchangeAddress!.toLowerCase())
  const token = { address: '0x' + '1'.repeat(40), decimals: 6, symbol: 'TEST' }
  const service = { id: 'service', type: 'access', serviceEndpoint: 'https://node.example', datatokenAddress: '0x' + '2'.repeat(40) }
  const asset = { id: 'did:ope:dataset', version: '4.1.0', services: [service] }
  t.mock.method(nautilus, 'getAsset', async () => asset)
  t.mock.method(Datatoken.prototype, 'getId', async () => 2)
  t.mock.method(Datatoken.prototype, 'getFixedRates', async () => [{ exchangeId: ZeroHash, contractAddress: plain }])
  t.mock.method(Datatoken.prototype, 'getDispensers', async () => [])
  t.mock.method(Datatoken.prototype, 'getPublishingMarketFee', async () => ({ publishMarketFeeAmount: '0' }))
  t.mock.method(FixedRateExchange.prototype, 'getExchange', async function (this: FixedRateExchange) {
    assert.equal(this.address, plain)
    return { active: true, baseToken: token.address, btDecimals: token.decimals }
  })
  const quote = t.mock.method(FixedRateExchange.prototype, 'calcBaseInGivenDatatokensOut', async () => ({ baseTokenAmount: '1.25' }))
  const change = t.mock.method(FixedRateExchange.prototype, 'setRate', async () => ({ wait: async () => ({ hash: ZeroHash }) }))
  const provider = {
    get: async () => nautilus, paymentToken: async () => token, formatAmount: async () => '1.25 TEST'
  } as unknown as NautilusService

  const price = await priceService(provider, nautilus, asset, service.id, 'access')
  assert.equal(price.amount, 1_250_000n)
  assert.equal((quote.mock.calls[0].this as FixedRateExchange).address, plain)
  assert.deepEqual(quote.mock.calls[0].arguments, [ZeroHash, '1', '0'])

  const executor = new OceanExecutors(undefined!, provider, undefined!, undefined!, undefined!, undefined!, undefined!, undefined!)
    .executors().find(e => e.kind === 'set_price')!
  await executor.execute({ input: { did: asset.id, serviceId: service.id, price: '2' } } as unknown as JobRecord, {
    requestId: 'test', onBehalfOf: { sub: 'sub', username: 'test' },
    signal: new AbortController().signal, checkSpend: async () => {}
  })
  assert.equal((change.mock.calls[0].this as FixedRateExchange).address, plain)
  assert.deepEqual(change.mock.calls[0].arguments, [ZeroHash, '2'])
})
