import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  baseUnits,
  chargedProviderFee,
  chargedPublishMarketFee,
  computeNodeBudget,
  FeeTokenError,
  inPaymentToken,
  orderTotal
} from './fees.js'

const TOKEN = '0x1111111111111111111111111111111111111111'
const OTHER = '0x2222222222222222222222222222222222222222'
const COLLECTOR = '0x3333333333333333333333333333333333333333'
const ZERO = '0x0000000000000000000000000000000000000000'

describe('baseUnits', () => {
  it('reads exact non-negative integers', () => {
    assert.equal(baseUnits('42'), 42n)
    assert.equal(baseUnits('0x10'), 16n)
    assert.equal(baseUnits(7), 7n)
    assert.equal(baseUnits(7n), 7n)
    for (const bad of ['1.5', '-1', 1.5, -1, 2 ** 60, 'abc', null, undefined, -1n]) assert.equal(baseUnits(bad), undefined)
  })
})

describe('chargedPublishMarketFee', () => {
  const fee = (amount: unknown, token = TOKEN, address = COLLECTOR) => ({
    publishMarketFeeAmount: amount,
    publishMarketFeeToken: token,
    publishMarketFeeAddress: address
  })

  it('returns the fee the datatoken pulls', () => {
    assert.deepEqual(chargedPublishMarketFee(fee('1000')), { token: TOKEN, amount: 1000n })
  })

  it('returns nothing when the contract transfers nothing', () => {
    assert.equal(chargedPublishMarketFee(undefined), undefined)
    assert.equal(chargedPublishMarketFee(fee('0')), undefined)
    assert.equal(chargedPublishMarketFee(fee('5', ZERO)), undefined)
    assert.equal(chargedPublishMarketFee(fee('5', TOKEN, ZERO)), undefined)
  })

  it('refuses an amount it cannot check', () => {
    assert.throws(() => chargedPublishMarketFee(fee('1.5')), FeeTokenError)
  })
})

describe('chargedProviderFee', () => {
  const fee = (amount: unknown, token: unknown = TOKEN, address: unknown = COLLECTOR) => ({
    providerFeeAmount: amount,
    providerFeeToken: token,
    providerFeeAddress: address
  })

  it('returns the fee the datatoken pulls', () => {
    assert.deepEqual(chargedProviderFee(fee('0x64')), { token: TOKEN, amount: 100n })
  })

  it('returns nothing for no fee', () => {
    assert.equal(chargedProviderFee(undefined), undefined)
    assert.equal(chargedProviderFee(fee('0')), undefined)
    assert.equal(chargedProviderFee(fee('')), undefined)
    assert.equal(chargedProviderFee(fee('5', ZERO)), undefined)
    assert.equal(chargedProviderFee(fee('5', TOKEN, ZERO)), undefined)
  })

  it('refuses an amount it cannot check', () => {
    assert.throws(() => chargedProviderFee(fee('ten')), FeeTokenError)
  })
})

describe('inPaymentToken', () => {
  it('accepts the payment token, in any case', () => {
    assert.equal(inPaymentToken('fee', { token: TOKEN.toUpperCase().replace('0X', '0x'), amount: 5n }, TOKEN), 5n)
    assert.equal(inPaymentToken('fee', undefined, TOKEN), 0n)
    // A zero charge in another token pulls nothing.
    assert.equal(inPaymentToken('fee', { token: OTHER, amount: 0n }, TOKEN), 0n)
  })

  it('refuses any other token with a clear error', () => {
    assert.throws(
      () => inPaymentToken('publish-market fee', { token: OTHER, amount: 1n }, TOKEN),
      (error: Error) =>
        error instanceof FeeTokenError && /publish-market fee/.test(error.message) && error.message.includes(OTHER)
    )
  })
})

describe('orderTotal and computeNodeBudget', () => {
  it('adds every component', () => {
    assert.equal(orderTotal({ price: 100n, publishMarketFee: 5n, providerFee: 2n }), 107n)
    assert.equal(orderTotal({ price: 0n, publishMarketFee: 5n, providerFee: 0n }), 5n)
  })

  it('defaults the node budget to what is left of the per-order cap', () => {
    assert.equal(computeNodeBudget(30n, 100n), 70n)
    assert.equal(computeNodeBudget(120n, 100n), 0n)
    assert.equal(computeNodeBudget(30n, 100n, 10n), 10n)
  })
})
