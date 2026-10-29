import { hkdfSync, randomBytes, timingSafeEqual } from 'node:crypto'
import { Inject, Injectable } from '@nestjs/common'
import type { Request, Response } from 'express'
import { EncryptJWT, type JWTPayload, jwtDecrypt } from 'jose'
import { GATEWAY_CONFIG, type GatewayConfig, type Principal } from '../../contracts.js'

// Short, because roles are a snapshot from login: a demoted admin loses access within the hour.
const SESSION_TTL_S = 60 * 60
const LOGIN_TTL_S = 10 * 60

/** The signed-in human on the gateway's pages. */
export interface WebSession {
  principal: Principal
  /** Anti-CSRF token, embedded in every form. */
  csrf: string
}

/** State of a login in progress (between /auth/login and /auth/callback). */
export interface LoginState {
  state: string
  nonce: string
  verifier: string
  returnTo: string
}

/**
 * Sessions are JWE cookies (`dir` + A256GCM, key derived from SESSION_SECRET), so the
 * gateway stays stateless across replicas. httpOnly, Secure, SameSite=Lax, 8 hours.
 */
@Injectable()
export class SessionService {
  private readonly key: Uint8Array
  private readonly secure: boolean
  readonly sessionCookie: string
  readonly loginCookie: string

  constructor(@Inject(GATEWAY_CONFIG) private readonly config: GatewayConfig) {
    this.key = new Uint8Array(
      hkdfSync('sha256', Buffer.from(config.SESSION_SECRET), Buffer.alloc(0), 'nautilus-mcp/web-session', 32)
    )
    this.secure = config.PUBLIC_URL.startsWith('https://')
    // The __Host- prefix pins the cookie to this host, path / and Secure.
    this.sessionCookie = this.secure ? '__Host-nmcp_session' : 'nmcp_session'
    this.loginCookie = this.secure ? '__Host-nmcp_login' : 'nmcp_login'
  }

  async read(req: Request): Promise<WebSession | undefined> {
    const payload = await this.open(readCookie(req, this.sessionCookie), 'session')
    const session = payload?.session as WebSession | undefined
    if (!session?.principal?.sub || typeof session.csrf !== 'string') return undefined
    return session
  }

  async start(res: Response, principal: Principal): Promise<void> {
    const session: WebSession = { principal, csrf: randomBytes(32).toString('base64url') }
    this.setCookie(res, this.sessionCookie, await this.seal({ session }, 'session', SESSION_TTL_S), SESSION_TTL_S)
  }

  end(res: Response): void {
    this.setCookie(res, this.sessionCookie, '', 0)
  }

  async saveLogin(res: Response, login: LoginState): Promise<void> {
    this.setCookie(res, this.loginCookie, await this.seal({ login }, 'login', LOGIN_TTL_S), LOGIN_TTL_S)
  }

  /** Reads and clears the login state (single use). */
  async takeLogin(req: Request, res: Response): Promise<LoginState | undefined> {
    const payload = await this.open(readCookie(req, this.loginCookie), 'login')
    this.setCookie(res, this.loginCookie, '', 0)
    return payload?.login as LoginState | undefined
  }

  csrfValid(session: WebSession, submitted: unknown): boolean {
    if (typeof submitted !== 'string') return false
    const a = Buffer.from(session.csrf)
    const b = Buffer.from(submitted)
    return a.length === b.length && timingSafeEqual(a, b)
  }

  private async seal(payload: JWTPayload, purpose: string, ttlSeconds: number): Promise<string> {
    return new EncryptJWT(payload)
      .setProtectedHeader({ alg: 'dir', enc: 'A256GCM' })
      .setIssuer(this.config.PUBLIC_URL)
      .setAudience(`nautilus-mcp-${purpose}`)
      .setIssuedAt()
      .setExpirationTime(`${ttlSeconds}s`)
      .encrypt(this.key)
  }

  private async open(token: string | undefined, purpose: string): Promise<JWTPayload | undefined> {
    if (!token) return undefined
    try {
      const { payload } = await jwtDecrypt(token, this.key, {
        issuer: this.config.PUBLIC_URL,
        audience: `nautilus-mcp-${purpose}`,
        keyManagementAlgorithms: ['dir'],
        contentEncryptionAlgorithms: ['A256GCM']
      })
      return payload
    } catch {
      return undefined
    }
  }

  private setCookie(res: Response, name: string, value: string, maxAgeSeconds: number): void {
    res.cookie(name, value, {
      httpOnly: true,
      secure: this.secure,
      sameSite: 'lax',
      path: '/',
      maxAge: maxAgeSeconds * 1000
    })
  }
}

function readCookie(req: Request, name: string): string | undefined {
  const header = req.headers.cookie
  if (!header) return undefined
  for (const part of header.split(';')) {
    const index = part.indexOf('=')
    if (index < 0) continue
    if (part.slice(0, index).trim() === name) return decodeURIComponent(part.slice(index + 1).trim())
  }
  return undefined
}
