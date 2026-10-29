import { Controller, Get, Inject, Res } from '@nestjs/common'
import { sql } from 'drizzle-orm'
import type { Response } from 'express'
import { APP_DB, type DbHandle } from '../contracts.js'

/** Liveness (the process serves HTTP) and readiness (the database is reachable). */
@Controller()
export class HealthController {
  constructor(@Inject(APP_DB) private readonly handle: DbHandle) {}

  @Get('healthz')
  liveness(@Res() res: Response): void {
    res.status(200).setHeader('Cache-Control', 'no-store').json({ status: 'ok' })
  }

  @Get('readyz')
  async readiness(@Res() res: Response): Promise<void> {
    res.setHeader('Cache-Control', 'no-store')
    try {
      await Promise.race([
        this.handle.db.execute(sql`select 1`),
        new Promise((_, reject) => setTimeout(() => reject(new Error('timeout')), 3000).unref())
      ])
      res.status(200).json({ status: 'ready' })
    } catch {
      res.status(503).json({ status: 'unavailable', checks: { database: 'unreachable' } })
    }
  }
}
