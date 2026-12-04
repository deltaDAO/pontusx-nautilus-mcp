import 'reflect-metadata'
import { chmodSync, writeFileSync } from 'node:fs'
import { hostname } from 'node:os'
import { parseArgs } from 'node:util'
import { NestFactory } from '@nestjs/core'
import { asc, desc, gt, sql } from 'drizzle-orm'
import { getOceanConfig } from '@deltadao/nautilus'
import { JsonRpcProvider } from 'ethers'
import { z } from 'zod'
import { type ChainBreak, type ChainedEvent, GENESIS_HASH, verifyChain } from '../../libs/audit/index.js'
import { bool, gatewayConfigSchema, loadConfig } from '../../libs/config/index.js'
import { auditEvents, connect, runMigrations } from '../../libs/db/index.js'
import { createFetch } from '../../libs/http/tls-fetch.js'
import { OpenBaoClient } from '../../libs/openbao/index.js'
import { guardOutput, SecretRegistry } from '../../libs/secrets/index.js'
import { NEXTCLOUD, type NextcloudService, ROLES, WALTID, type WaltIdService } from './contracts.js'
import { type AuditPayloadColumns, auditPayload } from './core/audit.recorder.js'
import { paymentTokenRefusal } from './ocean/payment-token-check.js'
import { createRemoteStore, describeRemoteStore, remoteStoreSecrets } from './ocean/remote-store.js'

const USAGE = `nautilus-mcp <command>

Commands:
  migrate                   apply the database migrations (MIGRATION_DATABASE_URL, else DATABASE_URL)
  audit verify              re-walk the audit hash chain (and compare with the OpenBao anchor, if set up)
  audit anchor              write the chain head, write-once, to OpenBao KV <BAO_KV_MOUNT>/audit-anchors/<seq>
  doctor                    check every integration and print a pass/fail table
  setup keycloak --out FILE create the clients, roles and audience mappers in the existing realm;
                            client secrets go to FILE (mode 0600), never to stdout
`

const out = (line = '') => process.stdout.write(`${line}\n`)

/** Only the keys a command needs, so `migrate` works before the full config exists. */
function env<T extends z.ZodRawShape>(shape: T): z.output<z.ZodObject<T>> {
  return loadConfig(z.object(shape))
}

const optionalUrl = z.string().optional()

// migrate ---------------------------------------------------------------------------------

async function migrate(): Promise<void> {
  const { MIGRATION_DATABASE_URL, DATABASE_URL } = env({ MIGRATION_DATABASE_URL: optionalUrl, DATABASE_URL: optionalUrl })
  const url = MIGRATION_DATABASE_URL ?? DATABASE_URL
  if (!url) throw new Error('set MIGRATION_DATABASE_URL (the schema owner) or DATABASE_URL')
  await runMigrations(url)
  out('migrations applied')
}

// audit -----------------------------------------------------------------------------------

// One write-once entry per anchored head (check-and-set 0): the gateway's OpenBao policy
// allows create but not update, so an anchor can never be replaced.
const ANCHOR_DIR = 'audit-anchors'
const anchorPath = (seq: number) => `${ANCHOR_DIR}/${String(seq).padStart(16, '0')}`

function baoFromEnv() {
  const config = env({
    BAO_ADDR: optionalUrl,
    BAO_AUTH: z.enum(['kubernetes', 'token']).default('kubernetes'),
    BAO_ROLE: z.string().default('nautilus-mcp-gateway'),
    BAO_TOKEN: z.string().optional(),
    BAO_KV_MOUNT: z.string().default('nautilus-secrets'),
    BAO_CA_CERT: z.string().optional()
  })
  if (!config.BAO_ADDR) return undefined
  const client = new OpenBaoClient({
    addr: config.BAO_ADDR.replace(/\/+$/, ''),
    auth: config.BAO_AUTH,
    role: config.BAO_ROLE,
    token: config.BAO_TOKEN,
    fetchImpl: createFetch({ ca: config.BAO_CA_CERT }, 30_000)
  })
  return { client, mount: config.BAO_KV_MOUNT }
}

/** A connection that may read the audit trail: the reader role, else the schema owner. */
function auditReadUrl(): string {
  const urls = env({
    AUDIT_READER_DATABASE_URL: optionalUrl,
    MIGRATION_DATABASE_URL: optionalUrl,
    DATABASE_URL: optionalUrl
  })
  const url = urls.AUDIT_READER_DATABASE_URL ?? urls.MIGRATION_DATABASE_URL
  if (!url) throw new Error('set AUDIT_READER_DATABASE_URL (role audit_reader) to read the audit trail')
  return url
}

async function auditVerify(): Promise<boolean> {
  const { db, pool } = connect(auditReadUrl(), 1)
  const breaks: ChainBreak[] = []
  let head = { seq: 0, hash: GENESIS_HASH }
  let count = 0
  const hashes = new Map<number, string>()
  const bao = baoFromEnv()
  let anchor: { seq?: number; hash?: string } | undefined
  try {
    if (bao) {
      const latest = (await bao.client.kvList(bao.mount, ANCHOR_DIR)).filter((key) => /^\d{16}$/.test(key)).sort().pop()
      if (latest) anchor = (await bao.client.kvGet(bao.mount, `${ANCHOR_DIR}/${latest}`)) as typeof anchor
    }
    for (;;) {
      const rows = await db
        .select({
          seq: auditEvents.seq,
          // The exact ISO string that was hashed (timestamptz renders differently otherwise).
          ts: sql<string>`to_char(${auditEvents.ts} at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')`,
          prevHash: auditEvents.prevHash,
          hash: auditEvents.hash,
          kcSub: auditEvents.kcSub,
          username: auditEvents.username,
          clientId: auditEvents.clientId,
          action: auditEvents.action,
          args: auditEvents.args,
          jobId: auditEvents.jobId,
          opId: auditEvents.opId,
          did: auditEvents.did,
          txHashes: auditEvents.txHashes,
          credentialIds: auditEvents.credentialIds,
          verifier: auditEvents.verifier,
          outcome: auditEvents.outcome,
          detail: auditEvents.detail,
          requestId: auditEvents.requestId
        })
        .from(auditEvents)
        .where(gt(auditEvents.seq, head.seq))
        .orderBy(asc(auditEvents.seq))
        .limit(1000)
      if (rows.length === 0) break
      const events: Array<ChainedEvent & { hash: string }> = rows.map((row) => ({
        seq: row.seq,
        ts: row.ts,
        prevHash: row.prevHash,
        hash: row.hash,
        payload: auditPayload(row as AuditPayloadColumns)
      }))
      const result = verifyChain(events, head)
      breaks.push(...result.breaks)
      if (anchor?.seq) for (const event of events) if (event.seq === anchor.seq) hashes.set(event.seq, event.hash)
      head = result.head
      count += rows.length
    }
  } finally {
    await pool.end()
  }

  out(`events checked: ${count}`)
  out(`head: seq ${head.seq} hash ${head.hash}`)
  for (const item of breaks.slice(0, 50)) out(`BREAK at seq ${item.seq}: ${item.reason}`)
  if (breaks.length > 50) out(`... and ${breaks.length - 50} more`)
  let anchorOk = true
  if (anchor?.seq && anchor.hash) {
    anchorOk = hashes.get(anchor.seq) === anchor.hash
    out(`anchor: seq ${anchor.seq} ${anchorOk ? 'matches' : 'DOES NOT MATCH (history was rewritten or truncated)'}`)
  } else {
    out(bao ? 'anchor: none written yet' : 'anchor: not checked (BAO_ADDR not set)')
  }
  const ok = breaks.length === 0 && anchorOk
  out(ok ? 'audit chain OK' : 'audit chain BROKEN')
  return ok
}

async function auditAnchor(): Promise<void> {
  const urls = env({ AUDIT_READER_DATABASE_URL: optionalUrl, AUDIT_DATABASE_URL: optionalUrl, MIGRATION_DATABASE_URL: optionalUrl })
  // audit_writer may read (seq, hash), which is all the anchor needs.
  const url = urls.AUDIT_READER_DATABASE_URL ?? urls.AUDIT_DATABASE_URL ?? urls.MIGRATION_DATABASE_URL
  if (!url) throw new Error('set AUDIT_READER_DATABASE_URL or AUDIT_DATABASE_URL')
  const bao = baoFromEnv()
  if (!bao) throw new Error('set BAO_ADDR (and BAO_AUTH / BAO_TOKEN) to write the anchor')
  const { db, pool } = connect(url, 1)
  try {
    const [head] = await db
      .select({ seq: auditEvents.seq, hash: auditEvents.hash })
      .from(auditEvents)
      .orderBy(desc(auditEvents.seq))
      .limit(1)
    if (!head) {
      out('the audit trail is empty; nothing to anchor')
      return
    }
    const path = anchorPath(head.seq)
    try {
      await bao.client.kvCreate(bao.mount, path, {
        seq: head.seq,
        hash: head.hash,
        anchoredAt: new Date().toISOString(),
        anchoredBy: hostname()
      })
    } catch (error) {
      // check-and-set 0 refuses an existing path: this head is already anchored.
      if ((error as { status?: number }).status === 400 && (await bao.client.kvGet(bao.mount, path))) {
        out(`seq ${head.seq} is already anchored at ${bao.mount}/${path}`)
        return
      }
      throw error
    }
    out(`anchored seq ${head.seq} hash ${head.hash} at ${bao.mount}/${path}`)
  } finally {
    await pool.end()
  }
}

// doctor ----------------------------------------------------------------------------------

interface Check {
  name: string
  ok: boolean
  detail: string
}

async function doctor(): Promise<boolean> {
  const checks: Check[] = []
  const registry = new SecretRegistry()
  const run = async (name: string, fn: () => Promise<string>) => {
    try {
      checks.push({ name, ok: true, detail: await withTimeout(fn(), 20_000) })
    } catch (error) {
      checks.push({ name, ok: false, detail: (error as Error)?.message ?? String(error) })
    }
  }

  let config: ReturnType<typeof loadConfig<typeof gatewayConfigSchema>>
  try {
    config = loadConfig(gatewayConfigSchema)
    checks.push({ name: 'configuration', ok: true, detail: 'valid' })
  } catch (error) {
    out((error as Error).message)
    printTable([{ name: 'configuration', ok: false, detail: 'invalid (see above)' }])
    return false
  }
  for (const secret of [
    config.KEYCLOAK_GATEWAY_CLIENT_SECRET,
    config.KEYCLOAK_SIGNER_CLIENT_SECRET,
    config.SESSION_SECRET,
    config.NEXTCLOUD_APP_PASSWORD,
    config.BAO_TOKEN,
    ...remoteStoreSecrets(config)
  ])
    registry.register(secret)

  await run('OIDC discovery', async () => {
    const response = await fetch(`${config.KEYCLOAK_ISSUER}/.well-known/openid-configuration`)
    if (!response.ok) throw new Error(`HTTP ${response.status}`)
    const metadata = (await response.json()) as { issuer?: string; jwks_uri?: string }
    if (metadata.issuer !== config.KEYCLOAK_ISSUER) throw new Error(`issuer is ${metadata.issuer}`)
    return `issuer ${metadata.issuer}`
  })

  const app = connect(config.DATABASE_URL, 1)
  const writer = connect(config.AUDIT_DATABASE_URL, 1)
  try {
    await run('database (app)', async () => {
      const result = await app.pool.query<{ user: string }>('select current_user as "user"')
      return `connected as ${result.rows[0]?.user}`
    })
    await run('audit_writer cannot change history', async () => {
      const result = await writer.pool.query<{ user: string; update: boolean; del: boolean; truncate: boolean }>(
        `select current_user as "user",
                has_any_column_privilege(current_user, 'audit_events', 'UPDATE') as "update",
                has_table_privilege(current_user, 'audit_events', 'DELETE') as del,
                has_table_privilege(current_user, 'audit_events', 'TRUNCATE') as truncate`
      )
      const row = result.rows[0]
      if (!row) throw new Error('no answer')
      const granted = [row.update && 'UPDATE', row.del && 'DELETE', row.truncate && 'TRUNCATE'].filter(Boolean)
      if (granted.length) throw new Error(`${row.user} has ${granted.join(', ')} on audit_events`)
      return `${row.user} may only INSERT`
    })
  } finally {
    await Promise.all([app.pool.end(), writer.pool.end()])
  }

  if (config.SECRETS_BACKEND === 'openbao' && config.BAO_ADDR) {
    await run('OpenBao', async () => {
      const bao = new OpenBaoClient({
        addr: config.BAO_ADDR as string,
        auth: config.BAO_AUTH,
        role: config.BAO_ROLE,
        token: config.BAO_TOKEN,
        fetchImpl: createFetch({ ca: config.BAO_CA_CERT }, 30_000)
      })
      const health = await bao.health()
      if (!health.initialized) throw new Error('not initialized')
      if (health.sealed) throw new Error('sealed')
      return `unsealed${health.version ? `, version ${health.version}` : ''}`
    })
  } else {
    checks.push({ name: 'OpenBao', ok: true, detail: 'skipped (SECRETS_BACKEND=env)' })
  }

  await run('signer', async () => {
    const signerFetch = createFetch(
      { cert: config.SIGNER_TLS_CERT, key: config.SIGNER_TLS_KEY, ca: config.SIGNER_TLS_CA },
      15_000
    )
    const response = await signerFetch(`${config.SIGNER_URL}/api/v1/health`)
    if (!response.ok) throw new Error(`HTTP ${response.status}`)
    return `healthy${config.SIGNER_TLS_CERT ? ' (mTLS)' : ''}`
  })

  await run('RPC', async () => {
    const provider = new JsonRpcProvider(config.RPC_URL)
    try {
      const network = await provider.getNetwork()
      if (Number(network.chainId) !== config.CHAIN_ID) throw new Error(`chain id ${network.chainId}, expected ${config.CHAIN_ID}`)
      return `chain ${network.chainId}, block ${await provider.getBlockNumber()}`
    } finally {
      provider.destroy()
    }
  })

  // nautilus refuses fixed-rate pricing in a base token the exchange's EnterpriseFeeCollector does not allow.
  if (config.PAYMENT_TOKEN)
    await run('PAYMENT_TOKEN on the fixed-rate exchange', async () => {
      const exchange = getOceanConfig(config.CHAIN_ID)?.fixedRateExchangeAddress
      if (!exchange) throw new Error(`no fixed-rate exchange known for chain ${config.CHAIN_ID}`)
      const provider = new JsonRpcProvider(config.RPC_URL, config.CHAIN_ID, { staticNetwork: true })
      try {
        const refusal = await paymentTokenRefusal(provider, config.CHAIN_ID, exchange, config.PAYMENT_TOKEN as string)
        if (refusal) throw new Error(refusal)
        return `${config.PAYMENT_TOKEN} sellable on ${exchange}`
      } finally {
        provider.destroy()
      }
    })

  // The same check nautilus runs before a publish mints anything: probe upload, read-back, key scopes.
  await run(`DDO store (${config.REMOTE_STORE})`, async () => {
    const store = createRemoteStore(config, registry)
    await store.check?.()
    return describeRemoteStore(config)
  })

  // The integrations' own health checks, inside a full application context (no HTTP server, no worker).
  try {
    process.env.LOG_LEVEL ??= 'error'
    const { AppModule } = await import('./app.module.js')
    const context = await NestFactory.createApplicationContext(AppModule, { logger: false, abortOnError: false })
    try {
      for (const [name, token] of [
        ['Nextcloud', NEXTCLOUD],
        ['wallet (access key)', WALTID]
      ] as const) {
        await run(name, async () => {
          const service = context.get<NextcloudService | WaltIdService>(token, { strict: false })
          const health = await service.health()
          if (!health.ok) throw new Error(health.detail)
          return health.detail
        })
      }
    } finally {
      await context.close()
    }
  } catch (error) {
    checks.push({ name: 'application context', ok: false, detail: (error as Error)?.message ?? String(error) })
  }

  printTable(checks.map((check) => ({ ...check, detail: guardOutput(check.detail, registry).value })))
  return checks.every((check) => check.ok)
}

function withTimeout<T>(promise: Promise<T>, ms: number): Promise<T> {
  let timer: NodeJS.Timeout | undefined
  return Promise.race([
    promise,
    new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new Error(`timed out after ${ms / 1000}s`)), ms)
    })
  ]).finally(() => clearTimeout(timer))
}

function printTable(checks: Check[]): void {
  const width = Math.max(...checks.map((check) => check.name.length), 5)
  out(`${'CHECK'.padEnd(width)}  RESULT  DETAIL`)
  for (const check of checks)
    out(`${check.name.padEnd(width)}  ${check.ok ? 'PASS  ' : 'FAIL  '}  ${check.detail.replace(/\s+/g, ' ').slice(0, 160)}`)
}

// setup keycloak --------------------------------------------------------------------------

interface KeycloakClient {
  id?: string
  clientId: string
  [key: string]: unknown
}

class KeycloakAdmin {
  private token?: string

  constructor(
    private readonly base: string,
    private readonly realm: string,
    private readonly credentials: {
      adminRealm: string
      user?: string
      password?: string
      clientId?: string
      clientSecret?: string
    }
  ) {}

  async login(): Promise<void> {
    const { adminRealm, user, password, clientId, clientSecret } = this.credentials
    const body = new URLSearchParams(
      clientId && clientSecret
        ? { grant_type: 'client_credentials', client_id: clientId, client_secret: clientSecret }
        : { grant_type: 'password', client_id: 'admin-cli', username: user ?? '', password: password ?? '' }
    )
    const response = await fetch(`${this.base}/realms/${encodeURIComponent(adminRealm)}/protocol/openid-connect/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body
    })
    if (!response.ok) throw new Error(`admin login failed: HTTP ${response.status}`)
    this.token = ((await response.json()) as { access_token: string }).access_token
  }

  async request<T>(method: string, path: string, body?: unknown): Promise<{ status: number; data?: T; location?: string }> {
    const response = await fetch(`${this.base}/admin/realms/${encodeURIComponent(this.realm)}${path}`, {
      method,
      headers: { authorization: `Bearer ${this.token}`, 'content-type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body)
    })
    if (response.status === 404) return { status: 404 }
    if (!response.ok) throw new Error(`${method} ${path}: HTTP ${response.status}`)
    const text = await response.text()
    return { status: response.status, data: text ? (JSON.parse(text) as T) : undefined, location: response.headers.get('location') ?? undefined }
  }

  /** Creates the client or brings an existing one to the desired settings. Returns its internal id. */
  async upsertClient(desired: KeycloakClient): Promise<{ id: string; created: boolean }> {
    const found = await this.request<KeycloakClient[]>('GET', `/clients?clientId=${encodeURIComponent(desired.clientId)}`)
    const existing = found.data?.find((client) => client.clientId === desired.clientId)
    if (existing?.id) {
      await this.request('PUT', `/clients/${existing.id}`, { ...existing, ...desired, id: existing.id })
      return { id: existing.id, created: false }
    }
    const created = await this.request('POST', '/clients', desired)
    const id = created.location?.split('/').pop()
    if (!id) throw new Error(`creating ${desired.clientId} returned no id`)
    return { id, created: true }
  }

  async ensureRole(clientUuid: string, name: string, description: string): Promise<boolean> {
    const found = await this.request('GET', `/clients/${clientUuid}/roles/${encodeURIComponent(name)}`)
    if (found.status !== 404) return false
    await this.request('POST', `/clients/${clientUuid}/roles`, { name, description })
    return true
  }

  async ensureAudienceMapper(clientUuid: string, name: string, config: Record<string, string>): Promise<boolean> {
    const mappers = await this.request<Array<{ id: string; name: string }>>('GET', `/clients/${clientUuid}/protocol-mappers/models`)
    const mapper = {
      name,
      protocol: 'openid-connect',
      protocolMapper: 'oidc-audience-mapper',
      config: { 'id.token.claim': 'false', 'access.token.claim': 'true', 'introspection.token.claim': 'true', ...config }
    }
    const existing = mappers.data?.find((item) => item.name === name)
    if (existing) {
      await this.request('PUT', `/clients/${clientUuid}/protocol-mappers/models/${existing.id}`, { ...mapper, id: existing.id })
      return false
    }
    await this.request('POST', `/clients/${clientUuid}/protocol-mappers/models`, mapper)
    return true
  }

  async clientSecret(clientUuid: string): Promise<string> {
    const secret = await this.request<{ value?: string }>('GET', `/clients/${clientUuid}/client-secret`)
    if (!secret.data?.value) throw new Error('the client has no secret')
    return secret.data.value
  }
}

async function setupKeycloak(outFile: string | undefined, extraRedirects: string[]): Promise<void> {
  const config = env({
    KEYCLOAK_ISSUER: z.string().url(),
    PUBLIC_URL: z.string().url(),
    KEYCLOAK_GATEWAY_CLIENT_ID: z.string().default('nautilus-mcp-gateway'),
    KEYCLOAK_SIGNER_CLIENT_ID: z.string().default('nautilus-signer-caller'),
    KEYCLOAK_MCP_CLIENT_ID: z.string().default('nautilus-mcp-client'),
    SIGNER_AUDIENCE: z.string().default('nautilus-signer'),
    KEYCLOAK_ADMIN_REALM: z.string().default('master'),
    KEYCLOAK_ADMIN_USER: z.string().optional(),
    KEYCLOAK_ADMIN_PASSWORD: z.string().optional(),
    KEYCLOAK_ADMIN_CLIENT_ID: z.string().optional(),
    KEYCLOAK_ADMIN_CLIENT_SECRET: z.string().optional(),
    ALLOW_INSECURE_HTTP: bool
  })
  const issuer = config.KEYCLOAK_ISSUER.replace(/\/+$/, '')
  const publicUrl = config.PUBLIC_URL.replace(/\/+$/, '')
  const match = /^(https?:\/\/.+)\/realms\/([^/]+)$/.exec(issuer)
  if (!match) throw new Error('KEYCLOAK_ISSUER must look like https://<host>/realms/<realm>')
  if (!config.ALLOW_INSECURE_HTTP && (!issuer.startsWith('https://') || !publicUrl.startsWith('https://')))
    throw new Error('KEYCLOAK_ISSUER and PUBLIC_URL must be https:// (ALLOW_INSECURE_HTTP=true for local development)')
  const hasUser = config.KEYCLOAK_ADMIN_USER && config.KEYCLOAK_ADMIN_PASSWORD
  const hasClient = config.KEYCLOAK_ADMIN_CLIENT_ID && config.KEYCLOAK_ADMIN_CLIENT_SECRET
  if (!hasUser && !hasClient)
    throw new Error('set KEYCLOAK_ADMIN_USER/KEYCLOAK_ADMIN_PASSWORD or KEYCLOAK_ADMIN_CLIENT_ID/KEYCLOAK_ADMIN_CLIENT_SECRET')

  const [, base, realm] = match
  const admin = new KeycloakAdmin(base, realm, {
    adminRealm: config.KEYCLOAK_ADMIN_REALM,
    user: config.KEYCLOAK_ADMIN_USER,
    password: config.KEYCLOAK_ADMIN_PASSWORD,
    clientId: config.KEYCLOAK_ADMIN_CLIENT_ID,
    clientSecret: config.KEYCLOAK_ADMIN_CLIENT_SECRET
  })
  await admin.login()
  const report = (what: string, created: boolean) => out(`${created ? 'created ' : 'up to date'}  ${what}`)
  const noImplicit = { implicitFlowEnabled: false, directAccessGrantsEnabled: false, frontchannelLogout: false }

  // 1. Public PKCE client for agent hosts (loopback redirects, RFC 8252).
  const mcp = await admin.upsertClient({
    clientId: config.KEYCLOAK_MCP_CLIENT_ID,
    name: 'nautilus-mcp agent hosts',
    protocol: 'openid-connect',
    enabled: true,
    publicClient: true,
    standardFlowEnabled: true,
    serviceAccountsEnabled: false,
    ...noImplicit,
    redirectUris: ['http://127.0.0.1/*', 'http://localhost/*', ...extraRedirects],
    webOrigins: [],
    attributes: { 'pkce.code.challenge.method': 'S256', 'oauth2.device.authorization.grant.enabled': 'false' }
  })
  report(`client ${config.KEYCLOAK_MCP_CLIENT_ID} (public, PKCE)`, mcp.created)

  // 2. Confidential gateway client: web-page login and the audience of MCP tokens.
  const gateway = await admin.upsertClient({
    clientId: config.KEYCLOAK_GATEWAY_CLIENT_ID,
    name: 'nautilus-mcp gateway',
    protocol: 'openid-connect',
    enabled: true,
    publicClient: false,
    clientAuthenticatorType: 'client-secret',
    standardFlowEnabled: true,
    serviceAccountsEnabled: false,
    ...noImplicit,
    redirectUris: [`${publicUrl}/auth/callback`],
    webOrigins: [],
    attributes: { 'pkce.code.challenge.method': 'S256', 'post.logout.redirect.uris': `${publicUrl}/*` }
  })
  report(`client ${config.KEYCLOAK_GATEWAY_CLIENT_ID} (confidential)`, gateway.created)

  // 3. Client-credentials client the gateway uses to call the signer.
  const signer = await admin.upsertClient({
    clientId: config.KEYCLOAK_SIGNER_CLIENT_ID,
    name: 'nautilus-mcp gateway -> signer',
    protocol: 'openid-connect',
    enabled: true,
    publicClient: false,
    clientAuthenticatorType: 'client-secret',
    standardFlowEnabled: false,
    serviceAccountsEnabled: true,
    ...noImplicit,
    redirectUris: [],
    webOrigins: []
  })
  report(`client ${config.KEYCLOAK_SIGNER_CLIENT_ID} (client credentials)`, signer.created)

  // 4. Tool roles on the gateway client.
  const descriptions: Record<(typeof ROLES)[number], string> = {
    'ocean:read': 'Search assets, browse the publish folder, read jobs',
    'ocean:publish': 'Publish, edit, price and revoke assets; manage secrets',
    'ocean:consume': 'Buy access and run compute jobs',
    'ocean:admin': 'Audit queries and the organisation credentials page'
  }
  for (const role of ROLES) report(`role ${role}`, await admin.ensureRole(gateway.id, role, descriptions[role]))

  // 5. Audience mappers (instead of the resource-indicators feature flag).
  report(
    `audience mapper ${config.KEYCLOAK_MCP_CLIENT_ID} -> aud=${config.KEYCLOAK_GATEWAY_CLIENT_ID}`,
    await admin.ensureAudienceMapper(mcp.id, `audience ${config.KEYCLOAK_GATEWAY_CLIENT_ID}`, {
      'included.client.audience': config.KEYCLOAK_GATEWAY_CLIENT_ID
    })
  )
  report(
    `audience mapper ${config.KEYCLOAK_SIGNER_CLIENT_ID} -> aud=${config.SIGNER_AUDIENCE}`,
    await admin.ensureAudienceMapper(signer.id, `audience ${config.SIGNER_AUDIENCE}`, {
      'included.custom.audience': config.SIGNER_AUDIENCE
    })
  )

  if (outFile) {
    const lines = [
      '# Generated by nautilus-mcp setup keycloak. Keep this file secret.',
      `KEYCLOAK_GATEWAY_CLIENT_SECRET=${await admin.clientSecret(gateway.id)}`,
      `KEYCLOAK_SIGNER_CLIENT_SECRET=${await admin.clientSecret(signer.id)}`,
      ''
    ]
    writeFileSync(outFile, lines.join('\n'), { mode: 0o600 })
    chmodSync(outFile, 0o600)
    out(`client secrets written to ${outFile} (mode 0600)`)
  } else {
    out('client secrets not exported: pass --out FILE to write them to a file')
  }
  out()
  out('Next: map the client roles of nautilus-mcp-gateway to your groups, for example')
  out('  data-readers -> ocean:read   data-publishers -> ocean:read, ocean:publish')
  out('  data-buyers  -> ocean:read, ocean:consume   platform-admins -> ocean:admin')
}

// main ------------------------------------------------------------------------------------

async function main(): Promise<number> {
  const { positionals, values } = parseArgs({
    allowPositionals: true,
    options: {
      out: { type: 'string' },
      redirect: { type: 'string', multiple: true },
      help: { type: 'boolean', short: 'h' }
    }
  })
  const [command, sub] = positionals
  if (values.help || !command) {
    out(USAGE)
    return command ? 0 : 1
  }
  switch (`${command} ${sub ?? ''}`.trim()) {
    case 'migrate':
      await migrate()
      return 0
    case 'audit verify':
      return (await auditVerify()) ? 0 : 2
    case 'audit anchor':
      await auditAnchor()
      return 0
    case 'doctor':
      return (await doctor()) ? 0 : 1
    case 'setup keycloak':
      await setupKeycloak(values.out, values.redirect ?? [])
      return 0
    default:
      out(USAGE)
      return 1
  }
}

main().then(
  (code) => process.exit(code),
  (error: Error) => {
    process.stderr.write(`error: ${error.message}\n`)
    process.exit(1)
  }
)
