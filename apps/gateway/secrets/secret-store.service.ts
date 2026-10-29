import { createHash, randomBytes, timingSafeEqual } from 'node:crypto'
import { Inject, Injectable } from '@nestjs/common'
import { and, desc, eq } from 'drizzle-orm'
import type { Logger } from 'pino'
import { secretRefs } from '../../../libs/db/index.js'
import { createFetch } from '../../../libs/http/tls-fetch.js'
import { OpenBaoClient } from '../../../libs/openbao/index.js'
import { newSecretId, originAllowed, parseSecretRef } from '../../../libs/secrets/index.js'
import {
  APP_DB,
  type DbHandle,
  GATEWAY_CONFIG,
  type GatewayConfig,
  LOGGER,
  type Principal,
  SECRET_REGISTRY,
  type SecretMetadata,
  type SecretRegistry,
  type SecretRequest,
  type SecretStore
} from '../contracts.js'

const REQUEST_TTL_MS = 10 * 60 * 1000
const MAX_VALUE_LENGTH = 16 * 1024
const MAX_ORIGINS = 10
/** Owner of gateway-created secrets in `secret_refs`. Not a Keycloak `sub` (those are UUIDs). */
const SYSTEM_OWNER = '@system'

export class SecretError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'SecretError'
  }
}

const sha256 = (value: string) => createHash('sha256').update(value).digest('hex')

function sameHash(a: string, b: string): boolean {
  const left = Buffer.from(a, 'hex')
  const right = Buffer.from(b, 'hex')
  return left.length === right.length && timingSafeEqual(left, right)
}

/** Where secret values live: OpenBao KV v2, or (development without OpenBao) process memory. */
interface ValueBackend {
  get(path: string): Promise<string | undefined>
  put(path: string, value: string): Promise<void>
  destroy(path: string): Promise<void>
}

class BaoBackend implements ValueBackend {
  constructor(
    private readonly bao: OpenBaoClient,
    private readonly mount: string
  ) {}

  async get(path: string) {
    const data = await this.bao.kvGet(this.mount, path)
    return typeof data?.value === 'string' ? data.value : undefined
  }

  put(path: string, value: string) {
    return this.bao.kvPut(this.mount, path, { value })
  }

  destroy(path: string) {
    return this.bao.kvDestroy(this.mount, path)
  }
}

class MemoryBackend implements ValueBackend {
  private readonly values = new Map<string, string>()

  async get(path: string) {
    return this.values.get(path)
  }

  async put(path: string, value: string) {
    this.values.set(path, value)
  }

  async destroy(path: string) {
    this.values.delete(path)
  }
}

/**
 * Secret metadata in `secret_refs`, values in OpenBao KV v2:
 *   users/<sha256(sub)>/<id>   secrets a user entered on the secret page
 *   system/<id>                gateway-owned secrets (Nextcloud share passwords)
 * Every value read or written here is registered with the output guard.
 */
@Injectable()
export class SecretStoreService implements SecretStore {
  private readonly values: ValueBackend

  constructor(
    @Inject(GATEWAY_CONFIG) private readonly config: GatewayConfig,
    @Inject(APP_DB) private readonly db: DbHandle,
    @Inject(SECRET_REGISTRY) private readonly registry: SecretRegistry,
    @Inject(LOGGER) private readonly logger: Logger
  ) {
    if (config.BAO_ADDR) {
      if (config.BAO_TOKEN) registry.register(config.BAO_TOKEN)
      const bao = new OpenBaoClient({
        addr: config.BAO_ADDR,
        auth: config.BAO_AUTH,
        role: config.BAO_ROLE,
        token: config.BAO_TOKEN,
        fetchImpl: config.BAO_CA_CERT ? createFetch({ ca: config.BAO_CA_CERT }) : undefined
      })
      this.values = new BaoBackend(bao, config.BAO_KV_MOUNT)
    } else {
      // The config schema allows this only with SECRETS_BACKEND=env, which production refuses.
      this.logger.warn('secrets: no BAO_ADDR, secret page values are kept in process memory (development only)')
      this.values = new MemoryBackend()
    }
  }

  private userPath(ownerSub: string, id: string) {
    return `users/${sha256(ownerSub)}/${id}`
  }

  private systemPath(id: string) {
    return `system/${id}`
  }

  private publicUrl(id: string, token: string) {
    return `${this.config.PUBLIC_URL}/secrets/${encodeURIComponent(id)}?t=${token}`
  }

  async createRequest(owner: Principal, purpose: string): Promise<SecretRequest> {
    const id = newSecretId()
    const token = randomBytes(32).toString('base64url')
    const expiresAt = new Date(Date.now() + REQUEST_TTL_MS)
    await this.db.db.insert(secretRefs).values({
      id,
      ownerSub: owner.sub,
      ownerUsername: owner.username,
      purpose: purpose.slice(0, 500),
      status: 'pending',
      allowedOrigins: [],
      requestTokenHash: sha256(token),
      requestExpiresAt: expiresAt
    })
    return { ref: `secret://bao/${id}`, id, url: this.publicUrl(id, token), expiresAt: expiresAt.toISOString() }
  }

  /** The pending, unexpired request behind `token`, or undefined. */
  private async pendingRequest(id: string, token: string) {
    if (!token) return undefined
    const [row] = await this.db.db.select().from(secretRefs).where(eq(secretRefs.id, id)).limit(1)
    if (!row || row.status !== 'pending' || !row.requestTokenHash) return undefined
    if (!sameHash(row.requestTokenHash, sha256(token))) return undefined
    if (row.requestExpiresAt.getTime() < Date.now()) return undefined
    return row
  }

  async describeRequest(id: string, token: string) {
    const row = await this.pendingRequest(id, token)
    if (!row) return undefined
    return { purpose: row.purpose, ownerSub: row.ownerSub, expiresAt: row.requestExpiresAt.toISOString() }
  }

  /** Normalises the origins the human entered; https only (http with ALLOW_INSECURE_HTTP). */
  private validateOrigins(allowedOrigins: string[]): string[] {
    if (!Array.isArray(allowedOrigins) || allowedOrigins.length === 0)
      throw new SecretError('at least one allowed origin is required')
    if (allowedOrigins.length > MAX_ORIGINS) throw new SecretError(`at most ${MAX_ORIGINS} allowed origins`)
    const origins = new Set<string>()
    for (const entry of allowedOrigins) {
      let url: URL
      try {
        url = new URL(String(entry).trim())
      } catch {
        throw new SecretError('an allowed origin is not a URL')
      }
      const httpAllowed = this.config.ALLOW_INSECURE_HTTP && url.protocol === 'http:'
      if (url.protocol !== 'https:' && !httpAllowed) throw new SecretError('allowed origins must be https:// URLs')
      if (url.username || url.password) throw new SecretError('allowed origins must not contain credentials')
      origins.add(url.origin)
    }
    return [...origins]
  }

  async complete(id: string, token: string, owner: Principal, value: string, allowedOrigins: string[]): Promise<void> {
    const row = await this.pendingRequest(id, token)
    if (!row) throw new SecretError('the secret request is unknown, expired or already used')
    if (row.ownerSub !== owner.sub) throw new SecretError('the secret request belongs to another user')
    if (typeof value !== 'string' || value.length === 0) throw new SecretError('the secret value is empty')
    if (value.length > MAX_VALUE_LENGTH) throw new SecretError('the secret value is too long')
    const origins = this.validateOrigins(allowedOrigins)

    this.registry.register(value)
    const path = this.userPath(owner.sub, id)
    await this.values.put(path, value)

    // Single use: only the request still pending under this token hash is moved to `set`.
    const updated = await this.db.db
      .update(secretRefs)
      .set({ status: 'set', allowedOrigins: origins, requestTokenHash: null, setAt: new Date() })
      .where(
        and(
          eq(secretRefs.id, id),
          eq(secretRefs.status, 'pending'),
          eq(secretRefs.ownerSub, owner.sub),
          eq(secretRefs.requestTokenHash, row.requestTokenHash as string)
        )
      )
      .returning({ id: secretRefs.id })
    if (updated.length === 0) {
      await this.values.destroy(path).catch(() => undefined)
      throw new SecretError('the secret request was already used')
    }
  }

  async list(owner: Principal): Promise<SecretMetadata[]> {
    const rows = await this.db.db
      .select()
      .from(secretRefs)
      .where(eq(secretRefs.ownerSub, owner.sub))
      .orderBy(desc(secretRefs.createdAt))
    return rows.map((row) => ({
      ref: `secret://bao/${row.id}`,
      purpose: row.purpose,
      status: row.status,
      allowedOrigins: row.allowedOrigins,
      createdAt: row.createdAt.toISOString(),
      setAt: row.setAt?.toISOString()
    }))
  }

  async revoke(ref: string, owner: Principal): Promise<void> {
    const { backend, id } = parseSecretRef(ref)
    if (backend !== 'bao') throw new SecretError('environment secrets cannot be revoked here')
    const [row] = await this.db.db.select().from(secretRefs).where(eq(secretRefs.id, id)).limit(1)
    if (!row || row.ownerSub !== owner.sub) throw new SecretError('unknown secret')
    if (row.status === 'revoked') return
    await this.values.destroy(this.userPath(owner.sub, id))
    await this.db.db
      .update(secretRefs)
      .set({ status: 'revoked', requestTokenHash: null, revokedAt: new Date() })
      .where(eq(secretRefs.id, id))
  }

  async resolve(ref: string, use: { ownerSub: string; destinationUrl: string }): Promise<string> {
    const { backend, id } = parseSecretRef(ref)
    if (backend === 'env') return this.resolveEnv(id, use.destinationUrl)

    const [row] = await this.db.db.select().from(secretRefs).where(eq(secretRefs.id, id)).limit(1)
    // One message for "unknown" and "someone else's", so refs cannot be probed.
    if (!row || row.ownerSub !== use.ownerSub) throw new SecretError(`secret ${ref} is unknown`)
    if (row.status !== 'set') throw new SecretError(`secret ${ref} is ${row.status}`)
    if (!originAllowed(use.destinationUrl, row.allowedOrigins))
      throw new SecretError(`secret ${ref} may not be sent to ${safeOrigin(use.destinationUrl)}`)
    const value = await this.values.get(this.userPath(row.ownerSub, id))
    if (value === undefined) throw new SecretError(`secret ${ref} has no stored value`)
    this.registry.register(value)
    return value
  }

  /** `secret://env/NAME` (development): the value of `NAME`, for the origins in `SECRET_ORIGINS_NAME`. */
  private resolveEnv(name: string, destinationUrl: string): string {
    if (this.config.SECRETS_BACKEND !== 'env') throw new SecretError('environment secrets are disabled')
    const origins = (process.env[`SECRET_ORIGINS_${name}`] ?? '')
      .split(',')
      .map((entry) => entry.trim())
      .filter(Boolean)
    if (origins.length === 0) throw new SecretError(`secret://env/${name} has no SECRET_ORIGINS_${name}`)
    if (!originAllowed(destinationUrl, origins))
      throw new SecretError(`secret://env/${name} may not be sent to ${safeOrigin(destinationUrl)}`)
    const value = process.env[name]
    if (!value) throw new SecretError(`secret://env/${name} is not set`)
    this.registry.register(value)
    return value
  }

  async putSystemSecret(purpose: string, value: string): Promise<string> {
    if (!value) throw new SecretError('the secret value is empty')
    this.registry.register(value)
    const id = newSecretId()
    await this.values.put(this.systemPath(id), value)
    await this.db.db.insert(secretRefs).values({
      id,
      ownerSub: SYSTEM_OWNER,
      ownerUsername: 'system',
      purpose: purpose.slice(0, 500),
      status: 'set',
      allowedOrigins: [],
      requestTokenHash: null,
      requestExpiresAt: new Date(),
      setAt: new Date()
    })
    return id
  }

  async getSystemSecret(id: string): Promise<string> {
    const [row] = await this.db.db.select().from(secretRefs).where(eq(secretRefs.id, id)).limit(1)
    if (!row || row.ownerSub !== SYSTEM_OWNER || row.status !== 'set') throw new SecretError('unknown system secret')
    const value = await this.values.get(this.systemPath(id))
    if (value === undefined) throw new SecretError('the system secret has no stored value')
    this.registry.register(value)
    return value
  }

  async destroySystemSecret(id: string): Promise<void> {
    const [row] = await this.db.db.select().from(secretRefs).where(eq(secretRefs.id, id)).limit(1)
    if (row && row.ownerSub !== SYSTEM_OWNER) throw new SecretError('not a system secret')
    await this.values.destroy(this.systemPath(id))
    if (row)
      await this.db.db
        .update(secretRefs)
        .set({ status: 'revoked', revokedAt: new Date() })
        .where(eq(secretRefs.id, id))
  }
}

function safeOrigin(url: string): string {
  try {
    return new URL(url).origin
  } catch {
    return 'an invalid URL'
  }
}
