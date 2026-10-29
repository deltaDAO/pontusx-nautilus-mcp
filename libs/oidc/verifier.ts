import { createRemoteJWKSet, type JWTPayload, jwtVerify } from 'jose'

/** The authenticated caller, as derived from a Keycloak access token. */
export interface Principal {
  /** Keycloak user id (`sub`). For a client-credentials token, the service account's id. */
  sub: string
  /** `preferred_username`, for humans reading the audit log. */
  username: string
  /** The client that obtained the token (`azp`). */
  clientId: string
  /** Client roles of `rolesClient`, e.g. `ocean:publish`. */
  roles: string[]
  /** Token expiry, seconds since epoch. */
  expiresAt?: number
}

export interface VerifierOptions {
  issuer: string
  /** Required `aud` value (Keycloak Audience mapper). */
  audience: string
  /** Client whose client roles become `Principal.roles`. */
  rolesClient?: string
  /** If set, only tokens obtained by these clients (`azp`) are accepted. */
  allowedClients?: readonly string[]
  fetchImpl?: typeof fetch
}

export class TokenError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'TokenError'
  }
}

/**
 * Verifies Keycloak access tokens offline against the realm's JWKS. Checks signature,
 * `iss`, `aud`, `exp`/`nbf` and, if configured, `azp`. Never forwards the token anywhere.
 */
export class KeycloakTokenVerifier {
  private jwks?: ReturnType<typeof createRemoteJWKSet>
  private jwksPromise?: Promise<ReturnType<typeof createRemoteJWKSet>>

  constructor(private readonly options: VerifierOptions) {}

  private async keySet() {
    if (this.jwks) return this.jwks
    this.jwksPromise ??= (async () => {
      const fetchImpl = this.options.fetchImpl ?? fetch
      const response = await fetchImpl(`${this.options.issuer}/.well-known/openid-configuration`)
      if (!response.ok) throw new TokenError(`OIDC discovery failed: HTTP ${response.status}`)
      const discovery = (await response.json()) as { issuer?: string; jwks_uri?: string }
      if (discovery.issuer !== this.options.issuer)
        throw new TokenError(`OIDC discovery returned issuer ${discovery.issuer}, expected ${this.options.issuer}`)
      if (!discovery.jwks_uri) throw new TokenError('OIDC discovery has no jwks_uri')
      this.jwks = createRemoteJWKSet(new URL(discovery.jwks_uri), { cooldownDuration: 30_000 })
      return this.jwks
    })().catch((error) => {
      this.jwksPromise = undefined
      throw error
    })
    return this.jwksPromise
  }

  async verify(token: string): Promise<Principal> {
    let payload: JWTPayload
    try {
      ;({ payload } = await jwtVerify(token, await this.keySet(), {
        issuer: this.options.issuer,
        audience: this.options.audience,
        algorithms: ['RS256', 'PS256', 'ES256', 'EdDSA'],
        clockTolerance: 30
      }))
    } catch (error) {
      if (error instanceof TokenError) throw error
      throw new TokenError(`invalid token: ${(error as Error).message}`)
    }
    return this.toPrincipal(payload)
  }

  toPrincipal(payload: JWTPayload): Principal {
    const claims = payload as JWTPayload & {
      azp?: string
      preferred_username?: string
      resource_access?: Record<string, { roles?: string[] }>
      typ?: string
    }
    if (claims.typ && claims.typ !== 'Bearer') throw new TokenError(`token type ${claims.typ} is not an access token`)
    if (!claims.sub) throw new TokenError('token has no sub')
    if (!claims.azp) throw new TokenError('token has no azp')
    if (this.options.allowedClients && !this.options.allowedClients.includes(claims.azp))
      throw new TokenError(`client ${claims.azp} is not allowed`)

    const roles = this.options.rolesClient
      ? (claims.resource_access?.[this.options.rolesClient]?.roles ?? [])
      : []

    return {
      sub: claims.sub,
      username: claims.preferred_username ?? claims.sub,
      clientId: claims.azp,
      roles,
      expiresAt: claims.exp
    }
  }
}
