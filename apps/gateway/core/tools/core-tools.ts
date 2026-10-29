import { Inject, Injectable, type OnModuleInit } from '@nestjs/common'
import { and, desc, eq, getTableColumns, gte, lt, lte, type SQL, sql } from 'drizzle-orm'
import { z } from 'zod'
import { knownNetwork } from '../../../../libs/config/index.js'
import { auditEvents } from '../../../../libs/db/index.js'
import {
  AUDIT_READER_DB,
  type AuditFields,
  type DbHandle,
  GATEWAY_CONFIG,
  type GatewayConfig,
  JOBS,
  type JobService,
  TOOLS,
  type ToolRegistry
} from '../../contracts.js'
import { Peers } from '../peers.js'

const OUTCOMES = ['allowed', 'denied', 'succeeded', 'failed', 'requested', 'confirmed', 'rejected', 'redacted'] as const satisfies readonly AuditFields['outcome'][]

/** Kinds of secret an agent can ask for; the page shows the server-written label, never agent text. */
const SECRET_KINDS = {
  http_authorization: 'Value of an HTTP Authorization header',
  api_key: 'API key',
  password: 'Password',
  bearer_token: 'Bearer token'
} as const

const auditQueryInput = z
  .object({
    sub: z.string().max(128).optional().describe('Keycloak user id (kc_sub)'),
    username: z.string().max(128).optional(),
    jobId: z.uuid().optional(),
    action: z.string().max(128).optional().describe('For example tool.publish_asset or job.access_asset'),
    outcome: z.enum(OUTCOMES).optional(),
    since: z.iso.datetime({ offset: true }).optional().describe('ISO 8601 timestamp, inclusive'),
    until: z.iso.datetime({ offset: true }).optional().describe('ISO 8601 timestamp, exclusive'),
    beforeSeq: z.number().int().positive().optional().describe('Pagination: return events older than this seq'),
    limit: z.number().int().min(1).max(200).default(50)
  })
  .strict()

/** The core's own tools: identity, jobs, audit and secrets. */
@Injectable()
export class CoreTools implements OnModuleInit {
  constructor(
    @Inject(TOOLS) private readonly tools: ToolRegistry,
    @Inject(JOBS) private readonly jobs: JobService,
    @Inject(AUDIT_READER_DB) private readonly auditReader: DbHandle | undefined,
    @Inject(GATEWAY_CONFIG) private readonly config: GatewayConfig,
    @Inject(Peers) private readonly peers: Peers
  ) {}

  /** The token paid assets are priced and capped in; free assets need none. */
  private paymentTokenInfo() {
    const address = this.config.PAYMENT_TOKEN
    if (!address) return { configured: false, note: 'only free assets can be bought' }
    const known = knownNetwork(this.config.CHAIN_ID)?.paymentToken
    return known && known.address.toLowerCase() === address.toLowerCase()
      ? { configured: true, address, symbol: known.symbol, decimals: known.decimals }
      : { configured: true, address }
  }

  onModuleInit(): void {
    this.tools.register({
      name: 'whoami',
      title: 'Who am I',
      description:
        'Shows the signed-in user, the client and the gateway roles this session acts with, plus the network (default OP Sepolia) and the payment token paid assets are priced in (default devEURAU).',
      role: 'ocean:read',
      annotations: { readOnlyHint: true, openWorldHint: false },
      input: z.object({}).strict(),
      handler: async (_input, { principal }) => ({
        kind: 'result',
        data: {
          sub: principal.sub,
          username: principal.username,
          clientId: principal.clientId,
          roles: principal.roles,
          gateway: this.config.PUBLIC_URL,
          network: { chainId: this.config.CHAIN_ID, name: knownNetwork(this.config.CHAIN_ID)?.name ?? `chain ${this.config.CHAIN_ID}` },
          paymentToken: this.paymentTokenInfo()
        }
      })
    })

    this.tools.register({
      name: 'get_job',
      title: 'Get job',
      description:
        'Status and result of a queued write operation (publish, purchase, compute). Poll it after the user confirmed the operation.',
      role: 'ocean:read',
      annotations: { readOnlyHint: true, openWorldHint: false },
      input: z.object({ jobId: z.uuid() }).strict(),
      handler: async ({ jobId }, { principal }) => {
        const job = await this.jobs.get(jobId, principal)
        if (!job) throw new Error(`no job ${jobId} that you may see`)
        return { kind: 'result', data: { ...job }, audit: { jobId } }
      }
    })

    this.tools.register({
      name: 'audit_query',
      title: 'Query the audit trail',
      description: 'Searches the hash-chained audit trail by user, job, action, outcome and time, newest first.',
      role: 'ocean:admin',
      annotations: { readOnlyHint: true, openWorldHint: false },
      input: auditQueryInput,
      handler: async (input) => {
        if (!this.auditReader) throw new Error('audit_query is not enabled (AUDIT_READER_DATABASE_URL is not set)')
        const where: SQL[] = []
        if (input.sub) where.push(eq(auditEvents.kcSub, input.sub))
        if (input.username) where.push(eq(auditEvents.username, input.username))
        if (input.jobId) where.push(eq(auditEvents.jobId, input.jobId))
        if (input.action) where.push(eq(auditEvents.action, input.action))
        if (input.outcome) where.push(eq(auditEvents.outcome, input.outcome))
        if (input.since) where.push(gte(auditEvents.ts, new Date(input.since).toISOString()))
        if (input.until) where.push(lt(auditEvents.ts, new Date(input.until).toISOString()))
        if (input.beforeSeq) where.push(lte(auditEvents.seq, input.beforeSeq - 1))
        const { ts: _ts, ...columns } = getTableColumns(auditEvents)
        const rows = await this.auditReader.db
          .select({
            ...columns,
            ts: sql<string>`to_char(${auditEvents.ts} at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')`
          })
          .from(auditEvents)
          .where(where.length ? and(...where) : undefined)
          .orderBy(desc(auditEvents.seq))
          .limit(input.limit)
        const events = rows.map(({ prevHash: _prev, ...row }) => row)
        return {
          kind: 'result',
          data: {
            events,
            nextBeforeSeq: rows.length === input.limit ? rows[rows.length - 1].seq : null
          }
        }
      }
    })

    this.tools.register({
      name: 'request_secret',
      title: 'Request a secret from the user',
      description:
        'Asks the user to enter a secret (password, API key, token) on a gateway web page, outside the chat. ' +
        'Returns a secretRef to pass to other tools, for example as headers: { Authorization: { secretRef } }. ' +
        'Never ask for secret values in the chat.',
      role: 'ocean:publish',
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
      input: z
        .object({
          kind: z.enum(Object.keys(SECRET_KINDS) as [keyof typeof SECRET_KINDS, ...(keyof typeof SECRET_KINDS)[]]),
          destination: z.url({ protocol: /^https?$/ }).describe('The URL the secret will be sent to (e.g. the data file URL)')
        })
        .strict(),
      handler: async ({ kind, destination }, { principal }) => {
        const origin = new URL(destination).origin
        const purpose = `${SECRET_KINDS[kind]} for ${origin}`
        const request = await this.peers.secrets.createRequest(principal, purpose)
        return {
          kind: 'url-elicitation',
          url: request.url,
          elicitationId: request.id,
          message: `Please enter the ${SECRET_KINDS[kind].toLowerCase()} for ${origin} on the gateway page.`,
          data: { secretRef: request.ref, status: 'pending', expiresAt: request.expiresAt, purpose },
          audit: { detail: purpose }
        }
      }
    })

    this.tools.register({
      name: 'list_secrets',
      title: 'List my secrets',
      description: 'Lists your secret references and their status and allowed origins. Never returns values.',
      role: 'ocean:publish',
      annotations: { readOnlyHint: true, openWorldHint: false },
      input: z.object({}).strict(),
      handler: async (_input, { principal }) => {
        const secrets = await this.peers.secrets.list(principal)
        return { kind: 'result', data: { secrets } }
      }
    })
  }
}
