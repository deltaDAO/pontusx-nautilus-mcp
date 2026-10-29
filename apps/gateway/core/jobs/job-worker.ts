import { randomUUID } from 'node:crypto'
import { type BeforeApplicationShutdown, Inject, Injectable } from '@nestjs/common'
import { and, asc, eq, sql } from 'drizzle-orm'
import pg from 'pg'
import type { Logger } from 'pino'
import { jobs } from '../../../../libs/db/index.js'
import { guardOutput, type SecretRegistry } from '../../../../libs/secrets/index.js'
import {
  APP_DB,
  AUDIT,
  type AuditRecorder,
  type DbHandle,
  EXECUTORS,
  GATEWAY_CONFIG,
  type GatewayConfig,
  type JobKind,
  type JobOutcome,
  type JobRecord,
  LOGGER,
  SECRET_REGISTRY,
  type WorkerContext
} from '../../contracts.js'
import { advisoryKey } from '../database.js'
import type { ExecutorRegistryService } from './executor-registry.js'
import { JOBS_CHANNEL, type JobRow, JobServiceImpl, spendLockKey } from './job.service.js'
import { assertWithinConfirmed, SpendPolicy } from './spend-policy.js'

const LOCK_RETRY_MS = 10_000
const POLL_MS = 5_000
const SHUTDOWN_WAIT_MS = 25_000
export const INTERRUPTED = 'interrupted — check transactions'
/**
 * After a job's deadline its executor is aborted; this is how long the worker then waits for
 * it to wind down before it moves on to the next job. Env `DEADLINE_GRACE_SECONDS`.
 */
const DEADLINE_GRACE_MS = secondsFromEnv('DEADLINE_GRACE_SECONDS', 60) * 1000

class DeadlineExceeded extends Error {
  constructor() {
    super('the job passed its deadline')
    this.name = 'DeadlineExceeded'
  }
}

/**
 * Runs confirmed jobs one at a time per wallet. While this replica is the wallet's writer it
 * holds a session-level advisory lock on a dedicated connection; other replicas retry every
 * 10 s. It wakes on `NOTIFY jobs` and polls every 5 s.
 *
 * A job that may have paid is never retried automatically: a `running` job found by a new
 * writer (after a crash or a lost connection) becomes `failed` with "interrupted".
 */
@Injectable()
export class JobWorker implements BeforeApplicationShutdown {
  private stopped = false
  private loop?: Promise<void>
  private wake?: () => void

  constructor(
    @Inject(GATEWAY_CONFIG) private readonly config: GatewayConfig,
    @Inject(APP_DB) private readonly handle: DbHandle,
    @Inject(AUDIT) private readonly audit: AuditRecorder,
    @Inject(EXECUTORS) private readonly executors: ExecutorRegistryService,
    @Inject(SECRET_REGISTRY) private readonly registry: SecretRegistry,
    @Inject(LOGGER) private readonly logger: Logger,
    @Inject(JobServiceImpl) private readonly jobService: JobServiceImpl,
    @Inject(SpendPolicy) private readonly spend: SpendPolicy
  ) {}

  /** Started by main.ts (not by the CLI, which builds the same application context). */
  start(): void {
    this.loop ??= this.run()
  }

  async beforeApplicationShutdown(): Promise<void> {
    this.stopped = true
    this.wake?.()
    if (!this.loop) return
    await Promise.race([this.loop, new Promise((resolve) => setTimeout(resolve, SHUTDOWN_WAIT_MS).unref())])
  }

  private async run(): Promise<void> {
    while (!this.stopped) {
      try {
        const wallet = await this.jobService.walletAddress()
        await this.serveWallet(wallet)
      } catch (error) {
        this.logger.error({ err: (error as Error).message }, 'job worker error')
      }
      if (!this.stopped) await this.sleep(LOCK_RETRY_MS)
    }
  }

  private sleep(ms: number): Promise<void> {
    return new Promise((resolve) => {
      const timer = setTimeout(done, ms)
      timer.unref()
      function done() {
        clearTimeout(timer)
        resolve()
      }
      this.wake = done
    })
  }

  /** Holds the wallet's writer lock for as long as the dedicated connection lives. */
  private async serveWallet(wallet: string): Promise<void> {
    const client = new pg.Client({ connectionString: this.config.DATABASE_URL, application_name: 'nautilus-mcp-worker' })
    let lost = false
    client.on('error', (error) => {
      lost = true
      this.logger.warn({ err: error.message }, 'worker connection lost; giving up the writer lock')
      this.wake?.()
    })
    client.on('end', () => {
      lost = true
      this.wake?.()
    })
    client.on('notification', () => this.wake?.())
    await client.connect()
    try {
      const { rows } = await client.query<{ locked: boolean }>('select pg_try_advisory_lock($1::bigint) as locked', [
        advisoryKey('writer', wallet)
      ])
      if (!rows[0]?.locked) return
      this.logger.info({ wallet }, 'this replica is the job writer for the wallet')
      await client.query(`LISTEN ${JOBS_CHANNEL}`)
      await this.recoverInterrupted(wallet)
      while (!this.stopped && !lost) {
        await this.jobService.expireStale()
        const worked = await this.processNext(wallet)
        if (!worked && !this.stopped && !lost) await this.sleep(POLL_MS)
      }
    } finally {
      // Ending the session releases the advisory lock.
      await client.end().catch(() => undefined)
    }
  }

  private async recoverInterrupted(wallet: string): Promise<void> {
    const stale = await this.handle.db
      .update(jobs)
      .set({ status: 'failed', error: INTERRUPTED, finishedAt: new Date() })
      .where(and(eq(jobs.wallet, wallet), eq(jobs.status, 'running')))
      .returning()
    for (const job of stale) {
      this.logger.warn({ jobId: job.id }, 'marked an interrupted job as failed')
      await this.audit.record({
        action: `job.${job.kind}`,
        outcome: 'failed',
        principal: principalOf(job),
        jobId: job.id,
        detail: INTERRUPTED
      })
    }
  }

  /** Claims and runs the oldest queued job. Returns false when there was none. */
  private async processNext(wallet: string): Promise<boolean> {
    const claimed = await this.handle.db.transaction(async (tx) => {
      const [job] = await tx
        .select()
        .from(jobs)
        .where(and(eq(jobs.wallet, wallet), eq(jobs.status, 'queued')))
        .orderBy(asc(jobs.confirmedAt), asc(jobs.createdAt))
        .limit(1)
        .for('update', { skipLocked: true })
      if (!job) return undefined
      const now = new Date()
      if (job.deadlineAt.getTime() <= now.getTime()) {
        await tx
          .update(jobs)
          .set({ status: 'failed', error: 'deadline passed before the job could start', finishedAt: now })
          .where(eq(jobs.id, job.id))
        return { job, expired: true }
      }
      await tx
        .update(jobs)
        .set({ status: 'running', startedAt: now, attempts: sql`${jobs.attempts} + 1` })
        .where(eq(jobs.id, job.id))
      return { job, expired: false }
    })
    if (!claimed) return false
    if (claimed.expired) {
      await this.audit.record({
        action: `job.${claimed.job.kind}`,
        outcome: 'failed',
        principal: principalOf(claimed.job),
        jobId: claimed.job.id,
        detail: 'deadline passed before the job could start'
      })
      return true
    }
    await this.execute(claimed.job, wallet)
    return true
  }

  private async execute(job: JobRow, wallet: string): Promise<void> {
    const requestId = randomUUID()
    const executor = this.executors.get(job.kind)
    if (!executor) {
      await this.finishFailed(job, `no executor is registered for ${job.kind}`, requestId)
      return
    }

    const record: JobRecord = {
      id: job.id,
      kind: job.kind as JobKind,
      wallet,
      input: job.input,
      summary: job.summary,
      requestedBySub: job.requestedBySub,
      requestedByUsername: job.requestedByUsername,
      clientId: job.clientId,
      spendEstimate: job.spendEstimate
    }
    const controller = new AbortController()
    const context: WorkerContext = {
      requestId,
      onBehalfOf: { sub: job.requestedBySub, username: job.requestedByUsername },
      signal: controller.signal,
      checkSpend: (actual) => {
        // Nothing is authorised for payment once the job is past its deadline.
        if (controller.signal.aborted) return Promise.reject(new DeadlineExceeded())
        return this.checkSpend(job, wallet, actual)
      }
    }

    this.logger.info({ jobId: job.id, kind: job.kind, requestId }, 'running job')
    const run = Promise.resolve().then(() => executor.execute(record, context))
    let timer: NodeJS.Timeout | undefined
    const deadline = new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new DeadlineExceeded()), Math.max(0, job.deadlineAt.getTime() - Date.now()))
    })

    try {
      const outcome = await Promise.race([run, deadline])
      await this.finishSucceeded(job, outcome, requestId)
    } catch (error) {
      if (error instanceof DeadlineExceeded) {
        // Abort the executor (downloads, uploads and further spend checks stop), mark the job
        // failed and never retry it: it may have paid.
        controller.abort(error)
        await this.finishFailed(job, `deadline exceeded; the operation may still complete — ${INTERRUPTED}`, requestId)
        const late = run.then(
          (outcome) => this.lateOutcome(job, outcome, requestId),
          (failure) => this.logger.warn({ jobId: job.id, err: (failure as Error).message }, 'job failed after its deadline')
        )
        // Give a signed write that is already in flight a bounded time to land before the
        // next job starts; a hostile node must not be able to hold the queue for longer.
        let grace: NodeJS.Timeout | undefined
        const settled = await Promise.race([
          late.then(() => true),
          new Promise<false>((resolve) => {
            grace = setTimeout(() => resolve(false), DEADLINE_GRACE_MS)
            grace.unref()
          })
        ])
        clearTimeout(grace)
        if (!settled)
          this.logger.warn(
            { jobId: job.id, graceMs: DEADLINE_GRACE_MS },
            'job still running after its deadline and the grace period; continuing with the queue'
          )
      } else {
        await this.finishFailed(job, (error as Error)?.message ?? String(error), requestId)
      }
    } finally {
      clearTimeout(timer)
      if (!controller.signal.aborted) controller.abort(new Error('the job finished'))
    }
  }

  /**
   * Authorises a payment of `actualAmount`, the job's cumulative total so far. Refuses when it
   * exceeds the estimate the human confirmed or a cap; otherwise records it as spent, so it
   * counts against the daily caps whatever happens to the job afterwards.
   */
  private async checkSpend(job: JobRow, wallet: string, actualAmount: string): Promise<void> {
    const amount = SpendPolicy.parseAmount(actualAmount)
    assertWithinConfirmed(amount, SpendPolicy.parseAmount(job.spendEstimate))
    await this.handle.db.transaction(async (tx) => {
      await tx.execute(sql`select pg_advisory_xact_lock(${spendLockKey(wallet)}::bigint)`)
      await this.spend.check(tx, { amount, sub: job.requestedBySub, wallet, excludeJobId: job.id })
      await tx
        .update(jobs)
        .set({
          spentAmount: sql`greatest(coalesce(${jobs.spentAmount}, '0')::numeric, ${amount.toString()}::numeric)::text`,
          spentAt: new Date()
        })
        .where(eq(jobs.id, job.id))
    })
  }

  private async finishSucceeded(job: JobRow, outcome: JobOutcome, requestId: string): Promise<void> {
    const guarded = guardOutput(outcome.result ?? {}, this.registry)
    const [updated] = await this.handle.db
      .update(jobs)
      .set({ status: 'succeeded', result: guarded.value, finishedAt: new Date() })
      .where(and(eq(jobs.id, job.id), eq(jobs.status, 'running')))
      .returning({ id: jobs.id })
    await this.audit.record({
      action: `job.${job.kind}`,
      outcome: 'succeeded',
      principal: principalOf(job),
      jobId: job.id,
      opId: outcome.opId,
      did: outcome.did,
      txHashes: outcome.txHashes,
      credentialIds: outcome.credentialIds,
      verifier: outcome.verifier,
      requestId,
      detail: updated ? undefined : 'finished after the job had been marked failed'
    })
    if (guarded.redactions > 0) await this.auditRedacted(job, guarded.redactions, requestId)
  }

  private async lateOutcome(job: JobRow, outcome: JobOutcome, requestId: string): Promise<void> {
    const guarded = guardOutput(outcome.result ?? {}, this.registry)
    await this.handle.db
      .update(jobs)
      .set({ result: guarded.value, error: `finished after its deadline; ${INTERRUPTED}` })
      .where(eq(jobs.id, job.id))
    await this.audit.record({
      action: `job.${job.kind}`,
      outcome: 'succeeded',
      principal: principalOf(job),
      jobId: job.id,
      opId: outcome.opId,
      did: outcome.did,
      txHashes: outcome.txHashes,
      credentialIds: outcome.credentialIds,
      verifier: outcome.verifier,
      requestId,
      detail: 'finished after its deadline'
    })
  }

  private async finishFailed(job: JobRow, message: string, requestId: string): Promise<void> {
    const guarded = guardOutput(message, this.registry)
    await this.handle.db
      .update(jobs)
      .set({ status: 'failed', error: guarded.value.slice(0, 2000), finishedAt: new Date() })
      .where(and(eq(jobs.id, job.id), eq(jobs.status, 'running')))
    this.logger.warn({ jobId: job.id, requestId, err: guarded.value }, 'job failed')
    await this.audit.record({
      action: `job.${job.kind}`,
      outcome: 'failed',
      principal: principalOf(job),
      jobId: job.id,
      requestId,
      detail: guarded.value
    })
    if (guarded.redactions > 0) await this.auditRedacted(job, guarded.redactions, requestId)
  }

  private auditRedacted(job: JobRow, redactions: number, requestId: string) {
    return this.audit.record({
      action: `job.${job.kind}`,
      outcome: 'redacted',
      principal: principalOf(job),
      jobId: job.id,
      requestId,
      detail: `${redactions} secret-like value(s) redacted from the job output`
    })
  }
}

function principalOf(job: Pick<JobRow, 'requestedBySub' | 'requestedByUsername' | 'clientId'>) {
  return { sub: job.requestedBySub, username: job.requestedByUsername, clientId: job.clientId }
}

function secondsFromEnv(name: string, fallback: number): number {
  const value = Number(process.env[name])
  return Number.isFinite(value) && value > 0 ? value : fallback
}
