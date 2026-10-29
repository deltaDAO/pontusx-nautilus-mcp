import { createHash, randomBytes, timingSafeEqual } from 'node:crypto'
import { Inject, Injectable } from '@nestjs/common'
import { and, count, eq, inArray, lt, sql } from 'drizzle-orm'
import { ACTIVE_JOB_STATUSES, jobs } from '../../../../libs/db/index.js'
import { guardOutput, type SecretRegistry } from '../../../../libs/secrets/index.js'
import {
  APP_DB,
  AUDIT,
  type AuditRecorder,
  type CreatedJob,
  type CreateJobRequest,
  type DbHandle,
  GATEWAY_CONFIG,
  type GatewayConfig,
  JOB_KINDS,
  type JobKind,
  type JobService,
  type JobView,
  type Principal,
  SECRET_REGISTRY
} from '../../contracts.js'
import { advisoryKey } from '../database.js'
import { Peers } from '../peers.js'
import { SpendLimitError, SpendPolicy } from './spend-policy.js'

/** How long a job waits for the human before it expires. */
export const CONFIRMATION_WINDOW_MS = 15 * 60 * 1000
/** The pg NOTIFY channel that wakes the workers. */
export const JOBS_CHANNEL = 'jobs'

export class JobRequestError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'JobRequestError'
  }
}

export type JobRow = typeof jobs.$inferSelect

export const sha256Hex = (value: string) => createHash('sha256').update(value).digest('hex')

export function tokenMatches(token: string, expectedHash: string | null): boolean {
  if (!expectedHash || !token) return false
  const actual = Buffer.from(sha256Hex(token), 'hex')
  const expected = Buffer.from(expectedHash, 'hex')
  return actual.length === expected.length && timingSafeEqual(actual, expected)
}

/** Lock key that serialises job creation per wallet, so quotas and caps cannot be raced. */
export const spendLockKey = (wallet: string) => advisoryKey('spend', wallet)

@Injectable()
export class JobServiceImpl implements JobService {
  private wallet?: Promise<string>

  constructor(
    @Inject(GATEWAY_CONFIG) private readonly config: GatewayConfig,
    @Inject(APP_DB) private readonly handle: DbHandle,
    @Inject(AUDIT) private readonly audit: AuditRecorder,
    @Inject(SECRET_REGISTRY) private readonly registry: SecretRegistry,
    @Inject(SpendPolicy) private readonly spend: SpendPolicy,
    @Inject(Peers) private readonly peers: Peers
  ) {}

  /** The organisation wallet (lower case), from the NAUTILUS provider. */
  walletAddress(): Promise<string> {
    this.wallet ??= this.peers.nautilus
      .walletAddress()
      .then((address) => address.toLowerCase())
      .catch((error) => {
        this.wallet = undefined
        throw error
      })
    return this.wallet
  }

  confirmUrl(jobId: string, token?: string): string {
    const base = `${this.config.PUBLIC_URL}/confirm/${encodeURIComponent(jobId)}`
    return token ? `${base}?t=${token}` : base
  }

  async create(request: CreateJobRequest): Promise<CreatedJob> {
    if (!(JOB_KINDS as readonly string[]).includes(request.kind)) throw new JobRequestError(`unknown job kind ${request.kind}`)
    const amount = SpendPolicy.parseAmount(request.spendEstimate)
    const wallet = await this.walletAddress()
    const { principal } = request
    // Inputs and summaries are stored and shown to humans: never let a secret value in.
    const input = guardOutput(request.input, this.registry)
    const summary = guardOutput(request.summary, this.registry)
    if (input.redactions > 0) throw new JobRequestError('the job input contains a secret value; pass a secretRef instead')

    await this.expireStale()

    const token = randomBytes(32).toString('base64url')
    const created = await this.handle.db.transaction(async (tx) => {
      await tx.execute(sql`select pg_advisory_xact_lock(${spendLockKey(wallet)}::bigint)`)

      if (request.idempotencyKey) {
        const [active] = await tx
          .select()
          .from(jobs)
          .where(and(eq(jobs.idempotencyKey, request.idempotencyKey), inArray(jobs.status, ACTIVE_JOB_STATUSES)))
          .limit(1)
        if (active) return { existing: active as JobRow }
      }

      const [{ pending }] = await tx
        .select({ pending: count() })
        .from(jobs)
        .where(and(eq(jobs.requestedBySub, principal.sub), inArray(jobs.status, ACTIVE_JOB_STATUSES)))
      if (pending >= this.config.MAX_PENDING_JOBS_PER_USER)
        throw new JobRequestError(
          `you already have ${pending} pending jobs (MAX_PENDING_JOBS_PER_USER=${this.config.MAX_PENDING_JOBS_PER_USER}); confirm, reject or wait for them first`
        )

      await this.spend.check(tx, { amount, sub: principal.sub, wallet })

      const [row] = await tx
        .insert(jobs)
        .values({
          wallet,
          kind: request.kind,
          status: 'awaiting_confirmation',
          requestedBySub: principal.sub,
          requestedByUsername: principal.username,
          clientId: principal.clientId,
          input: input.value,
          summary: summary.value,
          confirmTokenHash: sha256Hex(token),
          idempotencyKey: request.idempotencyKey ?? null,
          spendEstimate: amount.toString(),
          deadlineAt: new Date(Date.now() + CONFIRMATION_WINDOW_MS)
        })
        .returning({ id: jobs.id })
      return { id: row.id, existing: undefined }
    })

    if (created.existing) return this.join(created.existing, principal)

    await this.audit.record({
      action: `job.${request.kind}`,
      outcome: 'requested',
      principal,
      jobId: created.id,
      args: summary.value,
      requestId: request.requestId,
      detail: amount > 0n ? `spend estimate ${amount}` : undefined
    })
    const jobId = created.id
    return { jobId, confirmUrl: this.confirmUrl(jobId, token), existing: false }
  }

  /**
   * A repeated request with the same idempotency key joins the active job. While it still
   * awaits confirmation the requester gets a fresh confirmation token (the old link stops
   * working); afterwards the link only shows the job's status.
   */
  private async join(job: JobRow, principal: Principal): Promise<CreatedJob> {
    if (job.status === 'awaiting_confirmation' && job.requestedBySub === principal.sub) {
      const token = randomBytes(32).toString('base64url')
      const [updated] = await this.handle.db
        .update(jobs)
        .set({ confirmTokenHash: sha256Hex(token) })
        .where(and(eq(jobs.id, job.id), eq(jobs.status, 'awaiting_confirmation')))
        .returning({ id: jobs.id })
      if (updated) return { jobId: job.id, confirmUrl: this.confirmUrl(job.id, token), existing: true }
    }
    return { jobId: job.id, confirmUrl: this.confirmUrl(job.id), existing: true }
  }

  async get(jobId: string, principal: Principal): Promise<JobView | undefined> {
    if (!isUuid(jobId)) return undefined
    const [row] = await this.handle.db.select().from(jobs).where(eq(jobs.id, jobId)).limit(1)
    if (!row) return undefined
    if (row.requestedBySub !== principal.sub && !principal.roles.includes('ocean:admin')) return undefined
    return toView(row)
  }

  /** Raw row, for the confirmation page (which does its own ownership check). */
  async find(jobId: string): Promise<JobRow | undefined> {
    if (!isUuid(jobId)) return undefined
    const [row] = await this.handle.db.select().from(jobs).where(eq(jobs.id, jobId)).limit(1)
    return row
  }

  /**
   * Approves or rejects a job on the confirmation page. Single use: the token hash is
   * cleared, and the update only matches a job still awaiting confirmation by `principal`.
   */
  async decide(jobId: string, token: string, principal: Principal, approve: boolean, requestId: string) {
    await this.expireStale()
    const job = await this.find(jobId)
    if (!job || job.requestedBySub !== principal.sub) throw new JobRequestError('this confirmation link is not valid for you')
    if (job.status !== 'awaiting_confirmation') throw new JobRequestError(`the job is already ${job.status}`)
    if (!tokenMatches(token, job.confirmTokenHash))
      throw new JobRequestError('this confirmation link was replaced by a newer one; use the latest link from your agent')

    const now = new Date()
    const [updated] = await this.handle.db
      .update(jobs)
      .set(
        approve
          ? {
              status: 'queued',
              confirmTokenHash: null,
              confirmedAt: now,
              confirmedBySub: principal.sub,
              deadlineAt: new Date(now.getTime() + this.config.JOB_DEADLINE_MINUTES * 60_000)
            }
          : { status: 'rejected', confirmTokenHash: null, finishedAt: now }
      )
      .where(
        and(
          eq(jobs.id, jobId),
          eq(jobs.status, 'awaiting_confirmation'),
          eq(jobs.requestedBySub, principal.sub),
          eq(jobs.confirmTokenHash, job.confirmTokenHash as string)
        )
      )
      .returning({ id: jobs.id })
    if (!updated) throw new JobRequestError('the job changed while you were deciding; reload the page')

    await this.audit.record({
      action: `job.${job.kind}`,
      outcome: approve ? 'confirmed' : 'rejected',
      principal,
      jobId,
      requestId
    })
    if (approve) await this.handle.db.execute(sql`select pg_notify(${JOBS_CHANNEL}, ${jobId})`)
  }

  /** Jobs nobody confirmed within the window become `expired`. */
  async expireStale(): Promise<void> {
    const cutoff = new Date(Date.now() - CONFIRMATION_WINDOW_MS)
    const expired = await this.handle.db
      .update(jobs)
      .set({ status: 'expired', confirmTokenHash: null, finishedAt: new Date() })
      .where(and(eq(jobs.status, 'awaiting_confirmation'), lt(jobs.createdAt, cutoff)))
      .returning({ id: jobs.id, kind: jobs.kind, sub: jobs.requestedBySub, username: jobs.requestedByUsername, clientId: jobs.clientId })
    for (const job of expired)
      await this.audit.record({
        action: `job.${job.kind}`,
        outcome: 'failed',
        principal: { sub: job.sub, username: job.username, clientId: job.clientId },
        jobId: job.id,
        detail: 'expired: not confirmed within 15 minutes'
      })
  }
}

export function toView(row: JobRow): JobView {
  return {
    jobId: row.id,
    kind: row.kind as JobKind,
    status: row.status,
    summary: row.summary,
    result: row.result ?? undefined,
    error: row.error ?? undefined,
    createdAt: row.createdAt.toISOString(),
    finishedAt: row.finishedAt?.toISOString()
  }
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
export const isUuid = (value: string) => UUID.test(value)

export { SpendLimitError }
