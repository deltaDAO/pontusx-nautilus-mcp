import { Inject, Injectable } from '@nestjs/common'
import { desc, sql } from 'drizzle-orm'
import type { Logger } from 'pino'
import { eventHash, GENESIS_HASH } from '../../../libs/audit/index.js'
import { auditEvents } from '../../../libs/db/index.js'
import { guardOutput, type SecretRegistry } from '../../../libs/secrets/index.js'
import {
  AUDIT_WRITER_DB,
  type AuditFields,
  type AuditRecorder,
  type DbHandle,
  LOGGER,
  SECRET_REGISTRY
} from '../contracts.js'
import { advisoryKey } from './database.js'

/** The columns of an audit row that the hash covers, besides seq, ts and prev_hash. */
export interface AuditPayloadColumns {
  kcSub: string | null
  username: string | null
  clientId: string | null
  action: string
  args: Record<string, unknown> | null
  jobId: string | null
  opId: string | null
  did: string | null
  txHashes: string[] | null
  credentialIds: string[] | null
  verifier: string | null
  outcome: string
  detail: string | null
  requestId: string | null
}

/**
 * The hashed payload of a row. Used both when writing and by `audit verify`, so a row read
 * back from the database hashes exactly as it did when it was written.
 */
export function auditPayload(row: AuditPayloadColumns): Record<string, unknown> {
  return {
    kcSub: row.kcSub ?? null,
    username: row.username ?? null,
    clientId: row.clientId ?? null,
    action: row.action,
    args: row.args ?? null,
    jobId: row.jobId ?? null,
    opId: row.opId ?? null,
    did: row.did ?? null,
    txHashes: row.txHashes ?? null,
    credentialIds: row.credentialIds ?? null,
    verifier: row.verifier ?? null,
    outcome: row.outcome,
    detail: row.detail ?? null,
    requestId: row.requestId ?? null
  }
}

const CHAIN_LOCK = advisoryKey('audit-chain')
const MAX_DETAIL = 2000
const ATTEMPTS = 3

/**
 * Appends hash-chained audit events as the INSERT-only `audit_writer` role. Appends are
 * serialised with a transaction-scoped advisory lock: read the head (seq, hash), the only
 * columns the role may SELECT, then insert the next link.
 */
@Injectable()
export class AuditRecorderService implements AuditRecorder {
  constructor(
    @Inject(AUDIT_WRITER_DB) private readonly handle: DbHandle,
    @Inject(SECRET_REGISTRY) private readonly registry: SecretRegistry,
    @Inject(LOGGER) private readonly logger: Logger
  ) {}

  async record(event: AuditFields): Promise<void> {
    const args = event.args ? guardOutput(event.args, this.registry).value : null
    const detail = event.detail ? guardOutput(event.detail, this.registry).value.slice(0, MAX_DETAIL) : null
    const columns: AuditPayloadColumns = {
      kcSub: event.principal?.sub ?? null,
      username: event.principal?.username ?? null,
      clientId: event.principal?.clientId ?? null,
      action: event.action,
      args,
      jobId: event.jobId ?? null,
      opId: event.opId ?? null,
      did: event.did ?? null,
      txHashes: event.txHashes?.length ? event.txHashes : null,
      credentialIds: event.credentialIds?.length ? event.credentialIds : null,
      verifier: event.verifier ?? null,
      outcome: event.outcome,
      detail,
      requestId: event.requestId ?? null
    }

    let lastError: unknown
    for (let attempt = 1; attempt <= ATTEMPTS; attempt++) {
      try {
        await this.append(columns)
        return
      } catch (error) {
        lastError = error
        if (attempt < ATTEMPTS) await new Promise((resolve) => setTimeout(resolve, 50 * attempt))
      }
    }
    // Never lose an event silently: log it (guarded) and let the caller fail closed.
    this.logger.error(
      { audit: { ...columns, args: undefined }, err: (lastError as Error)?.message },
      'audit append failed'
    )
    throw new Error('audit trail unavailable')
  }

  private async append(columns: AuditPayloadColumns): Promise<void> {
    await this.handle.db.transaction(async (tx) => {
      await tx.execute(sql`select pg_advisory_xact_lock(${CHAIN_LOCK}::bigint)`)
      const [head] = await tx
        .select({ seq: auditEvents.seq, hash: auditEvents.hash })
        .from(auditEvents)
        .orderBy(desc(auditEvents.seq))
        .limit(1)
      const seq = (head?.seq ?? 0) + 1
      const prevHash = head?.hash ?? GENESIS_HASH
      const ts = new Date().toISOString()
      const hash = eventHash({ seq, ts, prevHash, payload: auditPayload(columns) })
      await tx.insert(auditEvents).values({ seq, ts, prevHash, hash, ...columns })
    })
  }
}
