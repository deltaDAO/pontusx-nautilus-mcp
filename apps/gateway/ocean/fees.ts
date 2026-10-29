/**
 * What ordering a service pays, component by component, and the rules every component must
 * follow. Pure functions (no chain or node access), so they can be tested on their own.
 *
 * nautilus pays, per order (see `utils/order.js` in nautilus):
 *   - the exchange price, in the exchange's base token (fixed-rate pricing only);
 *   - the datatoken's publish-market fee, in a token of the publisher's choosing, on every
 *     order, free (dispenser) ones included;
 *   - the provider fee the node quotes, in a token of the node's choosing.
 * A compute job also locks the node's escrow quote, in the job's payment token.
 *
 * The spend caps are counted in PAYMENT_TOKEN, so every component must be in it.
 */

export class FeeTokenError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'FeeTokenError'
  }
}

const ZERO = /^0x0{40}$/i

const isZeroAddress = (address: string | undefined | null) => !address || ZERO.test(address)

/** A non-negative integer amount in base units, or undefined when it is not one. */
export function baseUnits(value: unknown): bigint | undefined {
  if (typeof value === 'bigint') return value >= 0n ? value : undefined
  if (typeof value === 'number') return Number.isSafeInteger(value) && value >= 0 ? BigInt(value) : undefined
  if (typeof value === 'string' && /^(0x[0-9a-f]+|\d+)$/i.test(value.trim())) return BigInt(value.trim())
  return undefined
}

/** One charged amount in base units of `token`. */
export interface Charge {
  token: string
  amount: bigint
}

/**
 * The publish-market fee the datatoken pulls on an order, or undefined when it pulls none:
 * the contract transfers only when the amount is non-zero and the token and the collector
 * are set. An amount that is not an integer is refused (it cannot be checked).
 */
export function chargedPublishMarketFee(
  fee: { publishMarketFeeAddress?: string; publishMarketFeeToken?: string; publishMarketFeeAmount?: unknown } | undefined
): Charge | undefined {
  if (!fee || fee.publishMarketFeeAmount === undefined || fee.publishMarketFeeAmount === null) return undefined
  const amount = baseUnits(fee.publishMarketFeeAmount)
  if (amount === undefined) throw new FeeTokenError('the datatoken reports a publish-market fee that is not an integer amount')
  if (amount === 0n || isZeroAddress(fee.publishMarketFeeToken) || isZeroAddress(fee.publishMarketFeeAddress)) return undefined
  return { token: fee.publishMarketFeeToken as string, amount }
}

/**
 * The provider fee the datatoken pulls with the order, or undefined when it pulls none
 * (zero amount, or no token or collector). Mirrors nautilus's `chargedProviderFee`.
 */
export function chargedProviderFee(
  fee: { providerFeeAddress?: unknown; providerFeeToken?: unknown; providerFeeAmount?: unknown } | undefined
): Charge | undefined {
  if (!fee || fee.providerFeeAmount === undefined || fee.providerFeeAmount === null || fee.providerFeeAmount === '')
    return undefined
  const amount = baseUnits(fee.providerFeeAmount)
  if (amount === undefined) throw new FeeTokenError('the node quoted a provider fee that is not an integer amount')
  const token = typeof fee.providerFeeToken === 'string' ? fee.providerFeeToken : undefined
  const collector = typeof fee.providerFeeAddress === 'string' ? fee.providerFeeAddress : undefined
  if (amount === 0n || isZeroAddress(token) || isZeroAddress(collector)) return undefined
  return { token: token as string, amount }
}

/** Throws a FeeTokenError unless `charge` (if any) is in `paymentToken`; returns its amount (0 for none). */
export function inPaymentToken(what: string, charge: Charge | undefined, paymentToken: string): bigint {
  if (!charge || charge.amount === 0n) return 0n
  if (charge.token.toLowerCase() !== paymentToken.toLowerCase())
    throw new FeeTokenError(
      `the ${what} is charged in token ${charge.token}, not in the configured PAYMENT_TOKEN ${paymentToken}; it is refused because the spend caps are counted in PAYMENT_TOKEN`
    )
  return charge.amount
}

/** The components of one order, in PAYMENT_TOKEN base units. */
export interface OrderCost {
  /** The exchange price, its own fees included (0 for free pricing). */
  price: bigint
  publishMarketFee: bigint
  providerFee: bigint
}

export const orderTotal = (cost: OrderCost) => cost.price + cost.publishMarketFee + cost.providerFee

/**
 * The amount a compute job may pay the node (provider fees and escrow) on top of its orders:
 * `requested` when given, else what is left of the per-order cap after the orders.
 */
export function computeNodeBudget(orders: bigint, perOrderCap: bigint, requested?: bigint): bigint {
  if (requested !== undefined) return requested
  return perOrderCap > orders ? perOrderCap - orders : 0n
}
