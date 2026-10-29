import { randomUUID } from 'node:crypto'
import { All, Controller, Get, Inject, type OnApplicationShutdown, type OnModuleInit, Req, Res } from '@nestjs/common'
import { type NodeMcpRequestHandler, toNodeHandler } from '@modelcontextprotocol/node'
import {
  type AuthInfo,
  buildOAuthProtectedResourceMetadata,
  createMcpHandler,
  type McpHttpHandler,
  type OAuthMetadata
} from '@modelcontextprotocol/server'
import type { Request, Response } from 'express'
import type { Logger } from 'pino'
import { GATEWAY_CONFIG, type GatewayConfig, LOGGER, type Principal } from '../../contracts.js'
import { McpAuth } from './mcp-auth.js'
import { type McpCallAuth, ToolRegistryService } from './tool-registry.js'

/** Largest MCP request body the gateway accepts (the JSON body parser uses the same limit). */
export const MCP_MAX_BODY = 1024 * 1024

/**
 * The MCP endpoint (Streamable HTTP, 2026-07-28 with the stateless 2025 fallback). Every
 * request needs a Keycloak bearer token for the gateway audience; the verified principal is
 * passed to the per-request server as `authInfo.extra`.
 */
@Controller()
export class McpController implements OnModuleInit, OnApplicationShutdown {
  private handler!: McpHttpHandler
  private node!: NodeMcpRequestHandler

  constructor(
    @Inject(McpAuth) private readonly auth: McpAuth,
    @Inject(ToolRegistryService) private readonly tools: ToolRegistryService,
    @Inject(LOGGER) private readonly logger: Logger
  ) {}

  onModuleInit(): void {
    const onerror = (error: Error) => this.logger.warn({ err: error.message }, 'mcp request error')
    this.handler = createMcpHandler((context) => this.tools.buildServer(context), {
      legacy: 'stateless',
      maxRequestBodySize: MCP_MAX_BODY,
      onerror
    })
    this.node = toNodeHandler(this.handler, { onerror, maxRequestBodySize: MCP_MAX_BODY })
  }

  async onApplicationShutdown(): Promise<void> {
    await this.handler?.close()
  }

  @All('mcp')
  async mcp(@Req() req: Request, @Res() res: Response): Promise<void> {
    const requestId = randomUUID()
    res.setHeader('X-Request-Id', requestId)
    res.setHeader('Cache-Control', 'no-store')

    let principal: Principal
    try {
      principal = await this.auth.authenticate(req.headers.authorization)
    } catch {
      const presented = !!req.headers.authorization
      res
        .status(401)
        .setHeader('WWW-Authenticate', this.auth.challenge(presented))
        .json({
          error: presented ? 'invalid_token' : 'unauthorized',
          error_description: 'A valid access token for this gateway is required'
        })
      return
    }

    const extra: McpCallAuth = { principal, requestId }
    const authInfo: AuthInfo = {
      // The raw token stays out of the per-request context: tools never need it.
      token: '[verified]',
      clientId: principal.clientId,
      scopes: principal.roles,
      expiresAt: principal.expiresAt,
      resource: new URL(this.auth.resourceUrl),
      extra: extra as unknown as Record<string, unknown>
    }
    ;(req as Request & { auth?: AuthInfo }).auth = authInfo
    await this.node(req as never, res as never, req.body)
  }
}

/** RFC 9728 Protected Resource Metadata for the MCP endpoint. */
@Controller()
export class WellKnownController {
  constructor(
    @Inject(McpAuth) private readonly auth: McpAuth,
    @Inject(GATEWAY_CONFIG) private readonly config: GatewayConfig
  ) {}

  @Get(['.well-known/oauth-protected-resource', '.well-known/oauth-protected-resource/mcp'])
  async protectedResource(@Res() res: Response): Promise<void> {
    try {
      const metadata = buildOAuthProtectedResourceMetadata({
        oauthMetadata: (await this.auth.issuerMetadata()) as unknown as OAuthMetadata,
        resourceServerUrl: new URL(this.auth.resourceUrl),
        resourceName: 'nautilus-mcp (Ocean Enterprise gateway)',
        dangerouslyAllowInsecureIssuerUrl: this.config.ALLOW_INSECURE_HTTP
      })
      res
        .status(200)
        .setHeader('Access-Control-Allow-Origin', '*')
        .setHeader('Cache-Control', 'public, max-age=300')
        .json(metadata)
    } catch {
      res.status(503).setHeader('Cache-Control', 'no-store').json({ error: 'authorization server metadata unavailable' })
    }
  }
}
