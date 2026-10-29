import { sql } from 'drizzle-orm'
import { bigint, index, integer, jsonb, pgTable, text, timestamp, uniqueIndex, uuid } from 'drizzle-orm/pg-core'

/**
 * Job lifecycle:
 *   awaiting_confirmation -> queued -> running -> succeeded | failed
 *   awaiting_confirmation -> rejected | expired
 * Only the worker that holds the wallet's advisory lock moves a job to `running`.
 */
export const JOB_STATUSES = [
  'awaiting_confirmation',
  'queued',
  'running',
  'succeeded',
  'failed',
  'rejected',
  'expired'
] as const
export type JobStatus = (typeof JOB_STATUSES)[number]

export const ACTIVE_JOB_STATUSES: JobStatus[] = ['awaiting_confirmation', 'queued', 'running']

export const jobs = pgTable(
  'jobs',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    /** The wallet the job signs with: the unit of serialisation. */
    wallet: text('wallet').notNull(),
    kind: text('kind').notNull(),
    status: text('status').$type<JobStatus>().notNull(),
    requestedBySub: text('requested_by_sub').notNull(),
    requestedByUsername: text('requested_by_username').notNull(),
    clientId: text('client_id').notNull(),
    /** Validated tool input. Holds secret *references*, never secret values. */
    input: jsonb('input').$type<Record<string, unknown>>().notNull(),
    /** What the human is asked to confirm (file, hash, price, node, allow list). */
    summary: jsonb('summary').$type<Record<string, unknown>>().notNull(),
    /** sha256 of the single-use confirmation token. */
    confirmTokenHash: text('confirm_token_hash'),
    /** Purchases: did + service + user, so a repeated call does not buy twice. */
    idempotencyKey: text('idempotency_key'),
    /** Estimated spend in the payment token's smallest unit, for the daily caps. */
    /**
     * The spend the human confirmed, in the payment token's smallest unit. Set when the job is
     * created and never changed: the worker refuses to pay more than this.
     */
    spendEstimate: text('spend_estimate').notNull().default('0'),
    /**
     * The most the worker authorised for payment (cumulative for the job, smallest unit), set
     * when a spend check passes right before paying. Counts against the daily caps whatever
     * the job's final status.
     */
    spentAmount: text('spent_amount'),
    /** When `spent_amount` was last raised. */
    spentAt: timestamp('spent_at', { withTimezone: true }),
    /** Guarded (redacted) result. */
    result: jsonb('result').$type<Record<string, unknown>>(),
    error: text('error'),
    attempts: integer('attempts').notNull().default(0),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    confirmedAt: timestamp('confirmed_at', { withTimezone: true }),
    confirmedBySub: text('confirmed_by_sub'),
    startedAt: timestamp('started_at', { withTimezone: true }),
    finishedAt: timestamp('finished_at', { withTimezone: true }),
    deadlineAt: timestamp('deadline_at', { withTimezone: true }).notNull()
  },
  (table) => [
    index('jobs_claim_idx').on(table.wallet, table.status, table.createdAt),
    index('jobs_user_idx').on(table.requestedBySub, table.status),
    uniqueIndex('jobs_active_idempotency_idx')
      .on(table.idempotencyKey)
      .where(sql`${table.idempotencyKey} is not null and ${table.status} in ('awaiting_confirmation','queued','running')`)
  ]
)

/**
 * The audit trail. Hash-chained: `hash = sha256(prev_hash || canonical(seq, ts, payload))`.
 * The gateway writes it as `audit_writer`, which may INSERT and read only (seq, hash).
 */
export const auditEvents = pgTable(
  'audit_events',
  {
    seq: bigint('seq', { mode: 'number' }).primaryKey(),
    ts: timestamp('ts', { withTimezone: true, mode: 'string' }).notNull(),
    prevHash: text('prev_hash').notNull(),
    hash: text('hash').notNull(),
    kcSub: text('kc_sub'),
    username: text('username'),
    clientId: text('client_id'),
    action: text('action').notNull(),
    args: jsonb('args').$type<Record<string, unknown>>(),
    jobId: uuid('job_id'),
    opId: text('op_id'),
    did: text('did'),
    txHashes: jsonb('tx_hashes').$type<string[]>(),
    credentialIds: jsonb('credential_ids').$type<string[]>(),
    verifier: text('verifier'),
    outcome: text('outcome').notNull(),
    detail: text('detail'),
    requestId: text('request_id')
  },
  (table) => [index('audit_sub_idx').on(table.kcSub, table.seq), index('audit_job_idx').on(table.jobId)]
)

/** Metadata of secrets. Values live in OpenBao only. */
export const secretRefs = pgTable(
  'secret_refs',
  {
    id: text('id').primaryKey(),
    ownerSub: text('owner_sub').notNull(),
    ownerUsername: text('owner_username').notNull(),
    /** Server-generated purpose shown on the secret page. */
    purpose: text('purpose').notNull(),
    status: text('status').$type<'pending' | 'set' | 'revoked'>().notNull(),
    allowedOrigins: jsonb('allowed_origins').$type<string[]>().notNull().default([]),
    /** sha256 of the single-use request token in the elicitation URL. */
    requestTokenHash: text('request_token_hash'),
    requestExpiresAt: timestamp('request_expires_at', { withTimezone: true }).notNull(),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    setAt: timestamp('set_at', { withTimezone: true }),
    revokedAt: timestamp('revoked_at', { withTimezone: true })
  },
  (table) => [index('secret_refs_owner_idx').on(table.ownerSub)]
)

/** Nextcloud public shares created for published assets. */
export const shares = pgTable('shares', {
  id: uuid('id').primaryKey().defaultRandom(),
  shareId: text('share_id').notNull(),
  path: text('path').notNull(),
  sha256: text('sha256').notNull(),
  /** OpenBao secret id holding the share password. */
  passwordSecretId: text('password_secret_id').notNull(),
  did: text('did'),
  jobId: uuid('job_id'),
  createdBySub: text('created_by_sub').notNull(),
  expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  revokedAt: timestamp('revoked_at', { withTimezone: true })
})
