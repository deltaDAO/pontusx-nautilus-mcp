import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { assertWithinCaps, assertWithinConfirmed, countedSpend, parseAmount, SpendLimitError } from './spend-policy.js'

const config = { MAX_PER_ORDER: '10', MAX_PER_USER_DAY: '20', MAX_PER_WALLET_DAY: '50' }
const caps = { perOrder: 10n, perUserDay: 20n, perWalletDay: 50n }

describe('parseAmount', () => {
  it('accepts base-unit integers only', () => {
    assert.equal(parseAmount('0'), 0n)
    assert.equal(parseAmount('123456789012345678901234567890'), 123456789012345678901234567890n)
    for (const bad of ['', '-1', '1.5', '1e3', '0x10', ' 1'])
      assert.throws(() => parseAmount(bad), SpendLimitError, bad)
  })
})

describe('assertWithinConfirmed', () => {
  it('allows the confirmed amount and less', () => {
    assertWithinConfirmed(0n, 0n)
    assertWithinConfirmed(5n, 5n)
    assertWithinConfirmed(4n, 5n)
  })

  it('refuses an actual cost above the confirmed estimate', () => {
    assert.throws(() => assertWithinConfirmed(6n, 5n), /exceeds the confirmed estimate 5/)
    // A free job confirmed at 0 cannot start paying a fee.
    assert.throws(() => assertWithinConfirmed(1n, 0n), SpendLimitError)
  })
})

describe('assertWithinCaps', () => {
  const check = (amount: bigint, userTotal = 0n, walletTotal = 0n) =>
    assertWithinCaps({ amount, userTotal, walletTotal, caps, config })

  it('allows amounts within every cap', () => {
    check(0n, 1000n, 1000n)
    check(10n)
    check(10n, 10n, 40n)
  })

  it('refuses each cap', () => {
    assert.throws(() => check(11n), /MAX_PER_ORDER/)
    assert.throws(() => check(5n, 16n), /MAX_PER_USER_DAY/)
    assert.throws(() => check(5n, 0n, 46n), /MAX_PER_WALLET_DAY/)
  })
})

describe('countedSpend', () => {
  const job = (status: string, spendEstimate: string, spentAmount: string | null = null) => ({
    status,
    spendEstimate,
    spentAmount
  })

  it('reserves the estimate while a job is pending or running', () => {
    for (const status of ['awaiting_confirmation', 'queued', 'running']) assert.equal(countedSpend(job(status, '7')), 7n)
    assert.equal(countedSpend(job('running', '7', '3')), 7n)
  })

  it('counts a paid job whatever its final status', () => {
    assert.equal(countedSpend(job('failed', '7', '7')), 7n)
    assert.equal(countedSpend(job('failed', '7', '2')), 2n)
    assert.equal(countedSpend(job('succeeded', '7', '5')), 5n)
  })

  it('counts nothing for jobs that never paid', () => {
    for (const status of ['failed', 'rejected', 'expired']) assert.equal(countedSpend(job(status, '7')), 0n)
  })

  it('counts the estimate of a succeeded job from before spent_amount', () => {
    assert.equal(countedSpend(job('succeeded', '7')), 7n)
  })
})
