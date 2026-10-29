import { Inject, Injectable } from '@nestjs/common'
import { KeycloakTokenVerifier, TokenError } from '../../../../libs/oidc/index.js'
import { GATEWAY_CONFIG, type GatewayConfig, type Principal } from '../../contracts.js'

/**
 * Resource-server side of the MCP authorization: verifies Keycloak access tokens whose
 * audience is the gateway client (Audience mapper on `nautilus-mcp-client`) and maps the
 * gateway's client roles. The token itself is never stored or forwarded.
 */
@Injectable()
export class McpAuth {
  private readonly verifier: KeycloakTokenVerifier
  readonly resourceUrl: string
  readonly resourceMetadataUrl: string
  private discovery?: Promise<Record<string, unknown>>

  constructor(@Inject(GATEWAY_CONFIG) private readonly config: GatewayConfig) {
    this.verifier = new KeycloakTokenVerifier({
      issuer: config.KEYCLOAK_ISSUER,
      audience: config.KEYCLOAK_GATEWAY_CLIENT_ID,
      rolesClient: config.KEYCLOAK_GATEWAY_CLIENT_ID,
      allowedClients: config.KEYCLOAK_MCP_ALLOWED_CLIENTS
    })
    this.resourceUrl = `${config.PUBLIC_URL}/mcp`
    this.resourceMetadataUrl = `${config.PUBLIC_URL}/.well-known/oauth-protected-resource/mcp`
  }

  /** Verifies `Authorization: Bearer <token>`. Throws TokenError when missing or invalid. */
  async authenticate(header: string | undefined): Promise<Principal> {
    const match = /^Bearer\s+([A-Za-z0-9._~+/=-]+)\s*$/i.exec(header ?? '')
    if (!match) throw new TokenError('missing bearer token')
    return this.verifier.verify(match[1])
  }

  /** `WWW-Authenticate` for a 401 (RFC 6750 + RFC 9728 `resource_metadata`). */
  challenge(tokenPresented: boolean): string {
    const error = tokenPresented ? ', error="invalid_token", error_description="The access token is invalid or expired"' : ''
    return `Bearer resource_metadata="${this.resourceMetadataUrl}"${error}`
  }

  /** The realm's OIDC discovery document (cached; retried after a failure). */
  issuerMetadata(): Promise<Record<string, unknown>> {
    this.discovery ??= fetch(`${this.config.KEYCLOAK_ISSUER}/.well-known/openid-configuration`, {
      signal: AbortSignal.timeout(10_000)
    })
      .then(async (response) => {
        if (!response.ok) throw new Error(`OIDC discovery failed: HTTP ${response.status}`)
        const metadata = (await response.json()) as Record<string, unknown>
        if (metadata.issuer !== this.config.KEYCLOAK_ISSUER) throw new Error('OIDC discovery returned a different issuer')
        return metadata
      })
      .catch((error) => {
        this.discovery = undefined
        throw error
      })
    return this.discovery
  }
}
