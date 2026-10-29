import { Inject, Injectable } from '@nestjs/common'
import { and, eq, ne, sql } from 'drizzle-orm'
import { Contract, JsonRpcProvider, parseUnits } from 'ethers'
import { jobs } from '../../../../libs/db/index.js'
import { GATEWAY_CONFIG, type GatewayConfig } from '../../contracts.js'

type Executor = Pick<import('../../../../libs/db/index.js').Db, 'select'>

const DAY_MS = 24 * 60 * 60 * 1000

export class SpendLimitError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'SpendLimitError'
  }
}

export interface Caps {
  perOrder: bigint
  perUserDay: bigint
  perWalletDay: bigint
}

/**
 * The spend caps of the configuration, in the payment token's smallest unit. The decimal
 * caps are converted once with the token's `decimals()`; a cap of 0 allows no spending.
 * Days are rolling 24-hour windows.
 */
@Injectable()
export class SpendPolicy {
  private caps?: Promise<Caps>

  constructor(@Inject(GATEWAY_CONFIG) private readonly config: GatewayConfig) {}

  private loadCaps(): Promise<Caps> {
    this.caps ??= (async () => {
      const token = this.config.PAYMENT_TOKEN
      if (!token) return { perOrder: 0n, perUserDay: 0n, perWalletDay: 0n }
      const provider = new JsonRpcProvider(this.config.RPC_URL, this.config.CHAIN_ID, { staticNetwork: true })
      try {
        const erc20 = new Contract(token, ['function decimals() view returns (uint8)'], provider)
        const decimals = Number(await erc20.decimals())
        return {
          perOrder: parseUnits(this.config.MAX_PER_ORDER, decimals),
          perUserDay: parseUnits(this.config.MAX_PER_USER_DAY, decimals),
          perWalletDay: parseUnits(this.config.MAX_PER_WALLET_DAY, decimals)
        }
      } finally {
        provider.destroy()
      }
    })().catch((error) => {
      this.caps = undefined
      throw new Error(`cannot read the payment token's decimals: ${(error as Error).message}`)
    })
    return this.caps
  }

  static parseAmount(amount: string): bigint {
    return parseAmount(amount)
  }

  /**
   * Throws a SpendLimitError when spending `amount` would exceed a cap. Sums what the user's
   * and the wallet's jobs count over the last 24 hours (see `countedSpendSql`), excluding
   * `excludeJobId` (the job being re-checked by the worker). Run inside the transaction that
   * holds the spend lock.
   */
  async check(db: Executor, input: { amount: bigint; sub: string; wallet: string; excludeJobId?: string }) {
    if (input.amount === 0n) return
    if (!this.config.PAYMENT_TOKEN)
      throw new SpendLimitError('spending is disabled: no PAYMENT_TOKEN is configured')
    const caps = await this.loadCaps()
    const since = new Date(Date.now() - DAY_MS)
    const total = (scope: ReturnType<typeof eq>) =>
      db
        .select({ total: sql<string>`coalesce(sum(${countedSpendSql}), 0)::text` })
        .from(jobs)
        .where(
          and(
            scope,
            sql`coalesce(${jobs.spentAt}, ${jobs.createdAt}) >= ${since}`,
            input.excludeJobId ? ne(jobs.id, input.excludeJobId) : undefined
          )
        )
        .then((rows) => BigInt(rows[0]?.total ?? '0'))

    const [userTotal, walletTotal] = await Promise.all([
      total(eq(jobs.requestedBySub, input.sub)),
      total(eq(jobs.wallet, input.wallet))
    ])
    assertWithinCaps({ amount: input.amount, userTotal, walletTotal, caps, config: this.config })
  }
}

/**
 * What one job counts against the daily caps, in SQL (see `countedSpend` for the rule).
 * A job that paid counts whatever became of it afterwards: a node that takes the payment and
 * then fails the delivery must not make room for another purchase.
 */
const countedSpendSql = sql`case
  when ${jobs.status} in ('awaiting_confirmation', 'queued', 'running')
    then greatest(${jobs.spendEstimate}::numeric, coalesce(${jobs.spentAmount}, '0')::numeric)
  when ${jobs.spentAmount} is not null then ${jobs.spentAmount}::numeric
  when ${jobs.status} = 'succeeded' then ${jobs.spendEstimate}::numeric
  else 0
end`

/** A spend amount: a non-negative integer in the payment token's smallest unit. */
export function parseAmount(amount: string): bigint {
  if (!/^\d{1,78}$/.test(amount)) throw new SpendLimitError('the spend amount must be a non-negative integer in base units')
  return BigInt(amount)
}

/**
 * What one job counts against the daily caps; `countedSpendSql` is the same rule in SQL.
 *   - still pending or running: the confirmed estimate, or what it already authorised if more;
 *   - finished, after a payment was authorised: what was authorised, whatever the status;
 *   - succeeded without a record (rows from before `spent_amount`): the estimate;
 *   - anything else (rejected, expired, failed before paying): nothing.
 */
export function countedSpend(job: { status: string; spendEstimate: string; spentAmount: string | null }): bigint {
  const estimate = BigInt(job.spendEstimate)
  const spent = job.spentAmount === null ? undefined : BigInt(job.spentAmount)
  if (job.status === 'awaiting_confirmation' || job.status === 'queued' || job.status === 'running')
    return spent !== undefined && spent > estimate ? spent : estimate
  if (spent !== undefined) return spent
  return job.status === 'succeeded' ? estimate : 0n
}

/** Throws a SpendLimitError when `amount` on top of the 24-hour totals exceeds a cap. */
export function assertWithinCaps(input: {
  amount: bigint
  userTotal: bigint
  walletTotal: bigint
  caps: Caps
  config: Pick<GatewayConfig, 'MAX_PER_ORDER' | 'MAX_PER_USER_DAY' | 'MAX_PER_WALLET_DAY'>
}): void {
  const { amount, caps, config } = input
  if (amount === 0n) return
  if (amount > caps.perOrder) throw new SpendLimitError(`the amount exceeds MAX_PER_ORDER (${config.MAX_PER_ORDER})`)
  if (input.userTotal + amount > caps.perUserDay)
    throw new SpendLimitError(`the amount exceeds your daily limit MAX_PER_USER_DAY (${config.MAX_PER_USER_DAY})`)
  if (input.walletTotal + amount > caps.perWalletDay)
    throw new SpendLimitError(`the amount exceeds the wallet's daily limit MAX_PER_WALLET_DAY (${config.MAX_PER_WALLET_DAY})`)
}

/**
 * The worker's re-check: the job's actual total so far may not exceed what the human
 * confirmed. A publisher or node that raises the price (or a fee) after the confirmation is
 * refused, before anything is paid.
 */
export function assertWithinConfirmed(actual: bigint, confirmed: bigint): void {
  if (actual > confirmed)
    throw new SpendLimitError(
      `the actual cost ${actual} exceeds the confirmed estimate ${confirmed} (smallest unit of the payment token): the price or a fee rose after the confirmation. Nothing more was paid; request the job again to confirm the new cost`
    )
}
