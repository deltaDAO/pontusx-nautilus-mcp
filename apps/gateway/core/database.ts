import { createHash } from 'node:crypto'
import { Inject, Injectable, type OnApplicationShutdown } from '@nestjs/common'
import type { Logger } from 'pino'
import { APP_DB, AUDIT_READER_DB, AUDIT_WRITER_DB, type DbHandle, LOGGER } from '../contracts.js'

/**
 * A stable 64-bit advisory-lock key for `namespace:value`. Namespaces keep the locks of
 * different purposes apart (the worker's session lock must never collide with a
 * transaction lock taken while creating a job).
 */
export function advisoryKey(namespace: string, value = ''): string {
  return createHash('sha256').update(`nautilus-mcp:${namespace}:${value}`).digest().readBigInt64BE(0).toString()
}

/** Closes the pg pools when Nest shuts down. */
@Injectable()
export class DatabaseLifecycle implements OnApplicationShutdown {
  constructor(
    @Inject(APP_DB) private readonly app: DbHandle,
    @Inject(AUDIT_WRITER_DB) private readonly auditWriter: DbHandle,
    @Inject(AUDIT_READER_DB) private readonly auditReader: DbHandle | undefined,
    @Inject(LOGGER) private readonly logger: Logger
  ) {}

  async onApplicationShutdown(): Promise<void> {
    const pools = [this.app, this.auditWriter, this.auditReader].filter((handle): handle is DbHandle => !!handle)
    await Promise.all(
      pools.map((handle) =>
        handle.pool.end().catch((error: Error) => this.logger.warn({ err: error.message }, 'closing a pg pool failed'))
      )
    )
  }
}
