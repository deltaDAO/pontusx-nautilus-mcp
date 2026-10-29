import { Controller, Get, Inject, Injectable, Post, Req, Res } from '@nestjs/common'
import type { Request, Response } from 'express'
import { decodeJwt } from 'jose'
import * as client from 'openid-client'
import type { Logger } from 'pino'
import { GATEWAY_CONFIG, type GatewayConfig, LOGGER, type Principal, type Role } from '../../contracts.js'
import { csrfField, html, sendMessage, sendPage, setPageHeaders } from './html.js'
import { SessionService, type WebSession } from './session.js'

/** Paths a login may return to: only the gateway's own pages. */
const RETURN_TO = /^\/(confirm|secrets|admin)\/[A-Za-z0-9/_.~%?=&-]*$/

export function safeReturnTo(value: unknown): string {
  return typeof value === 'string' && RETURN_TO.test(value) && !value.includes('//') ? value : '/admin/credentials'
}

/**
 * Login for the gateway's pages: OpenID Connect authorization code + PKCE with the
 * confidential gateway client. The session holds the user's id, name and gateway roles.
 */
@Injectable()
export class OidcLogin {
  private configuration?: Promise<client.Configuration>

  constructor(@Inject(GATEWAY_CONFIG) private readonly config: GatewayConfig) {}

  get redirectUri(): string {
    return `${this.config.PUBLIC_URL}/auth/callback`
  }

  discover(): Promise<client.Configuration> {
    this.configuration ??= client
      .discovery(
        new URL(this.config.KEYCLOAK_ISSUER),
        this.config.KEYCLOAK_GATEWAY_CLIENT_ID,
        undefined,
        client.ClientSecretBasic(this.config.KEYCLOAK_GATEWAY_CLIENT_SECRET),
        this.config.ALLOW_INSECURE_HTTP ? { execute: [client.allowInsecureRequests] } : undefined
      )
      .catch((error) => {
        this.configuration = undefined
        throw error
      })
    return this.configuration
  }

  /** Builds the principal from the validated ID token and the gateway client roles of the access token. */
  toPrincipal(tokens: client.TokenEndpointResponse & client.TokenEndpointResponseHelpers): Principal {
    const idToken = tokens.claims()
    if (!idToken?.sub) throw new Error('no ID token in the token response')
    // The access token comes straight from the token endpoint over TLS (OIDC Core 3.1.3.8).
    const access = decodeJwt(tokens.access_token) as {
      sub?: string
      azp?: string
      exp?: number
      resource_access?: Record<string, { roles?: string[] }>
    }
    if (access.sub !== idToken.sub) throw new Error('access token subject does not match the ID token')
    if (access.azp !== this.config.KEYCLOAK_GATEWAY_CLIENT_ID) throw new Error('access token was issued to another client')
    return {
      sub: idToken.sub,
      username: typeof idToken.preferred_username === 'string' ? idToken.preferred_username : idToken.sub,
      clientId: this.config.KEYCLOAK_GATEWAY_CLIENT_ID,
      roles: access.resource_access?.[this.config.KEYCLOAK_GATEWAY_CLIENT_ID]?.roles ?? [],
      expiresAt: access.exp
    }
  }
}

/**
 * Resolves the signed-in user of a page, or redirects to the login and returns undefined.
 * With `role`, a user without it gets a 403 page.
 */
export async function requireSession(
  sessions: SessionService,
  req: Request,
  res: Response,
  role?: Role
): Promise<WebSession | undefined> {
  const session = await sessions.read(req)
  if (!session) {
    setPageHeaders(res)
    if (req.method !== 'GET') {
      sendMessage(res, 401, 'Signed out', 'Your session has expired. Open the link again to sign in.')
      return undefined
    }
    res.redirect(303, `/auth/login?returnTo=${encodeURIComponent(req.originalUrl)}`)
    return undefined
  }
  if (role && !session.principal.roles.includes(role)) {
    sendMessage(res, 403, 'Not allowed', `This page requires the role ${role}.`, 'error', session.principal.username)
    return undefined
  }
  return session
}

@Controller('auth')
export class AuthController {
  constructor(
    @Inject(OidcLogin) private readonly oidc: OidcLogin,
    @Inject(SessionService) private readonly sessions: SessionService,
    @Inject(LOGGER) private readonly logger: Logger
  ) {}

  @Get('login')
  async login(@Req() req: Request, @Res() res: Response): Promise<void> {
    setPageHeaders(res)
    try {
      const configuration = await this.oidc.discover()
      const verifier = client.randomPKCECodeVerifier()
      const state = client.randomState()
      const nonce = client.randomNonce()
      await this.sessions.saveLogin(res, { state, nonce, verifier, returnTo: safeReturnTo(req.query.returnTo) })
      const url = client.buildAuthorizationUrl(configuration, {
        redirect_uri: this.oidc.redirectUri,
        response_type: 'code',
        scope: 'openid',
        state,
        nonce,
        code_challenge: await client.calculatePKCECodeChallenge(verifier),
        code_challenge_method: 'S256'
      })
      res.redirect(303, url.href)
    } catch (error) {
      this.logger.error({ err: (error as Error).message }, 'login could not start')
      sendMessage(res, 503, 'Sign-in unavailable', 'The identity provider cannot be reached. Try again later.')
    }
  }

  @Get('callback')
  async callback(@Req() req: Request, @Res() res: Response): Promise<void> {
    setPageHeaders(res)
    const login = await this.sessions.takeLogin(req, res)
    if (!login) {
      sendMessage(res, 400, 'Sign-in failed', 'The sign-in took too long or was started in another browser. Open the link again.')
      return
    }
    try {
      const configuration = await this.oidc.discover()
      // Rebuild the URL from PUBLIC_URL so the Host header cannot influence the redirect_uri check.
      const query = req.originalUrl.includes('?') ? req.originalUrl.slice(req.originalUrl.indexOf('?')) : ''
      const tokens = await client.authorizationCodeGrant(configuration, new URL(`${this.oidc.redirectUri}${query}`), {
        pkceCodeVerifier: login.verifier,
        expectedState: login.state,
        expectedNonce: login.nonce,
        idTokenExpected: true
      })
      await this.sessions.start(res, this.oidc.toPrincipal(tokens))
      res.redirect(303, safeReturnTo(login.returnTo))
    } catch (error) {
      this.logger.warn({ err: (error as Error).message }, 'login failed')
      sendMessage(res, 401, 'Sign-in failed', 'The sign-in could not be completed. Open the link again.')
    }
  }

  @Get('logout')
  async logoutPage(@Req() req: Request, @Res() res: Response): Promise<void> {
    const session = await this.sessions.read(req)
    if (!session) {
      sendMessage(res, 200, 'Signed out', 'You are not signed in.', 'ok')
      return
    }
    sendPage(
      res,
      200,
      'Sign out',
      html`<form method="post" action="/auth/logout">${csrfField(session.csrf)}<button class="primary" type="submit">Sign out</button></form>`,
      session.principal.username
    )
  }

  @Post('logout')
  async logout(@Req() req: Request, @Res() res: Response): Promise<void> {
    const session = await this.sessions.read(req)
    if (session && !this.sessions.csrfValid(session, (req.body as Record<string, unknown> | undefined)?._csrf)) {
      sendMessage(res, 403, 'Not allowed', 'The form has expired. Reload the page and try again.')
      return
    }
    this.sessions.end(res)
    sendMessage(res, 200, 'Signed out', 'You are signed out of the gateway pages.', 'ok')
  }
}
