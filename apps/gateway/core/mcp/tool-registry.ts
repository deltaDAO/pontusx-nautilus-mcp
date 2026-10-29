import { hkdfSync } from 'node:crypto'
import { Inject, Injectable } from '@nestjs/common'
import {
  CLIENT_CAPABILITIES_META_KEY,
  type CallToolResult,
  createRequestStateCodec,
  type InputRequiredResult,
  inputRequired,
  type McpRequestContext,
  McpServer,
  type RequestStateCodec,
  type ServerContext,
  type StandardSchemaWithJSON
} from '@modelcontextprotocol/server'
import type { Logger } from 'pino'
import { z } from 'zod'
import { findSecretInInput, guardOutput, type SecretRegistry } from '../../../../libs/secrets/index.js'
import {
  AUDIT,
  type AuditFields,
  type AuditRecorder,
  GATEWAY_CONFIG,
  type GatewayConfig,
  LOGGER,
  type Principal,
  SECRET_REGISTRY,
  type ToolDefinition,
  type ToolOutcome,
  type ToolRegistry
} from '../../contracts.js'

export const SERVER_INFO = { name: 'nautilus-mcp', version: '0.1.0' }

/** What the gateway puts into `AuthInfo.extra` after verifying the bearer token. */
export interface McpCallAuth {
  principal: Principal
  requestId: string
}

/** Carried in `requestState` across the URL-elicitation round trip (HMAC-signed, bound to the user). */
interface ElicitationState {
  tool: string
  text: string
  data: Record<string, unknown>
}

const SERVER_INSTRUCTIONS = [
  'Ocean Enterprise gateway. You act for the signed-in user with the organisation wallet.',
  'Write operations are queued and must be confirmed by the human on a web page; poll get_job for the result.',
  'Never ask the user for passwords, API keys or tokens in chat: call request_secret and pass the returned secretRef.'
].join(' ')

/**
 * The MCP tools of every module, and the one place they are called. Each call runs:
 * role check -> secret-in-input check -> zod parse -> handler -> output guard -> audit.
 */
@Injectable()
export class ToolRegistryService implements ToolRegistry {
  private readonly tools = new Map<string, ToolDefinition<unknown>>()
  private readonly stateCodec: RequestStateCodec<ElicitationState>

  constructor(
    @Inject(GATEWAY_CONFIG) config: GatewayConfig,
    @Inject(AUDIT) private readonly audit: AuditRecorder,
    @Inject(SECRET_REGISTRY) private readonly registry: SecretRegistry,
    @Inject(LOGGER) private readonly logger: Logger
  ) {
    const key = Buffer.from(
      hkdfSync('sha256', Buffer.from(config.SESSION_SECRET), Buffer.alloc(0), 'nautilus-mcp/mcp-request-state', 32)
    )
    this.stateCodec = createRequestStateCodec<ElicitationState>({
      key,
      ttlSeconds: 15 * 60,
      bind: (ctx) => (ctx.http?.authInfo?.extra as McpCallAuth | undefined)?.principal.sub ?? ''
    })
  }

  register<I>(tool: ToolDefinition<I>): void {
    if (!/^[a-z][a-z0-9_]{0,63}$/.test(tool.name)) throw new Error(`invalid tool name ${tool.name}`)
    if (this.tools.has(tool.name)) throw new Error(`tool ${tool.name} is already registered`)
    this.tools.set(tool.name, tool as ToolDefinition<unknown>)
  }

  list(): ToolDefinition<unknown>[] {
    return [...this.tools.values()]
  }

  /** The per-request server factory for `createMcpHandler`. */
  buildServer(context: McpRequestContext): McpServer {
    const server = new McpServer(SERVER_INFO, {
      instructions: SERVER_INSTRUCTIONS,
      requestState: { verify: (state, ctx) => this.stateCodec.verify(state, ctx) }
    })
    const auth = context.authInfo?.extra as McpCallAuth | undefined
    for (const tool of this.tools.values()) {
      server.registerTool(
        tool.name,
        {
          title: tool.title,
          description: `${tool.description}\n\nRequires the role ${tool.role}.`,
          inputSchema: passthroughSchema(tool.input),
          annotations: { title: tool.title, ...tool.annotations }
        },
        (args: unknown, ctx: ServerContext) => this.call(tool, args, ctx, auth, context.era)
      )
    }
    return server
  }

  private async call(
    tool: ToolDefinition<unknown>,
    rawArgs: unknown,
    ctx: ServerContext,
    auth: McpCallAuth | undefined,
    era: McpRequestContext['era']
  ): Promise<CallToolResult | InputRequiredResult> {
    if (!auth) return errorResult('not authenticated')
    const { principal, requestId } = auth

    // Second round of a URL elicitation: the call already ran (and was audited) in round one.
    const state = ctx.mcpReq.requestState<ElicitationState>()
    if (state !== undefined) {
      if (typeof state !== 'object' || state === null || state.tool !== tool.name) return errorResult('invalid request state')
      return { content: [{ type: 'text', text: state.text }], structuredContent: state.data }
    }

    const args = guardOutput(asRecord(rawArgs), this.registry).value
    const base: Omit<AuditFields, 'outcome'> = { action: `tool.${tool.name}`, principal, requestId, args }

    try {
      if (!principal.roles.includes(tool.role)) {
        await this.audit.record({ ...base, outcome: 'denied', detail: `missing role ${tool.role}` })
        return errorResult(`Access denied: ${tool.name} requires the role ${tool.role}.`)
      }

      // Shapes that look like credentials, and any value this process knows to be secret.
      const secretAt =
        findSecretInInput(rawArgs) ?? (this.registry.redact(JSON.stringify(rawArgs ?? {})).count > 0 ? '(a known secret value)' : undefined)
      if (secretAt) {
        await this.audit.record({ ...base, outcome: 'denied', detail: `secret-like value in input at ${secretAt}` })
        return errorResult(
          `Refused: the input field "${secretAt}" looks like a secret. Never pass passwords, tokens or keys to a tool; ` +
            'call request_secret and pass the returned secretRef instead.'
        )
      }

      const parsed = tool.input.safeParse(rawArgs ?? {})
      if (!parsed.success) {
        const issues = parsed.error.issues.map((issue) => `${issue.path.join('.') || '(input)'}: ${issue.message}`)
        await this.audit.record({ ...base, outcome: 'failed', detail: `invalid input: ${issues.join('; ')}` })
        return errorResult(guardOutput(`Invalid input:\n${issues.join('\n')}`, this.registry).value)
      }

      let outcome: ToolOutcome
      try {
        outcome = await tool.handler(parsed.data, { principal, requestId })
      } catch (error) {
        const message = guardOutput((error as Error)?.message ?? String(error), this.registry)
        this.logger.warn({ tool: tool.name, requestId, err: message.value }, 'tool failed')
        await this.audit.record({ ...base, outcome: 'failed', detail: message.value })
        if (message.redactions > 0) await this.auditRedacted(base, message.redactions)
        return errorResult(message.value)
      }

      if (outcome.kind === 'result') {
        const guarded = guardOutput(outcome.data, this.registry)
        await this.audit.record({ ...base, ...outcome.audit, outcome: 'succeeded' })
        if (guarded.redactions > 0) await this.auditRedacted(base, guarded.redactions)
        return { content: [{ type: 'text', text: JSON.stringify(guarded.value, null, 2) }], structuredContent: guarded.value }
      }

      const guarded = guardOutput(
        { url: outcome.url, message: outcome.message, data: { ...outcome.data, url: outcome.url } },
        this.registry
      )
      await this.audit.record({ ...base, ...outcome.audit, outcome: 'requested' })
      if (guarded.redactions > 0) await this.auditRedacted(base, guarded.redactions)
      const { url, message, data } = guarded.value
      const text =
        `${message}\n\nThe user must open this link in a browser to continue (it only works for them):\n${url}\n\n` +
        JSON.stringify(data, null, 2)

      if (era === 'modern' && supportsUrlElicitation(ctx)) {
        return inputRequired({
          inputRequests: { [outcome.elicitationId]: inputRequired.elicitUrl({ message, url }) },
          requestState: await this.stateCodec.mint({ tool: tool.name, text, data }, ctx)
        })
      }
      return { content: [{ type: 'text', text }], structuredContent: data }
    } catch (error) {
      // Audit or infrastructure failure: fail closed, without details.
      this.logger.error({ tool: tool.name, requestId, err: (error as Error)?.message }, 'tool call aborted')
      return errorResult('The gateway could not complete this call (audit or infrastructure error). Try again later.')
    }
  }

  private auditRedacted(base: Omit<AuditFields, 'outcome'>, redactions: number) {
    return this.audit.record({
      ...base,
      outcome: 'redacted',
      detail: `${redactions} secret-like value(s) redacted from the output`
    })
  }
}

function errorResult(text: string): CallToolResult {
  return { isError: true, content: [{ type: 'text', text }] }
}

function asRecord(value: unknown): Record<string, unknown> {
  if (value && typeof value === 'object' && !Array.isArray(value)) return value as Record<string, unknown>
  return { value }
}

/** Whether the request declares URL-mode elicitation (2026-07-28 per-request envelope). */
function supportsUrlElicitation(ctx: ServerContext): boolean {
  const envelope = ctx.mcpReq.envelope as Record<string, unknown> | undefined
  const capabilities = envelope?.[CLIENT_CAPABILITIES_META_KEY] as { elicitation?: { url?: unknown } } | undefined
  return !!capabilities?.elicitation?.url
}

/**
 * Advertises the zod schema in tools/list but lets every argument through to the registry,
 * so the secret check runs before validation and validation failures are audited too.
 */
function passthroughSchema(schema: z.ZodType): StandardSchemaWithJSON<Record<string, unknown>> {
  const toJson = () => z.toJSONSchema(schema, { io: 'input', unrepresentable: 'any' }) as Record<string, unknown>
  return {
    '~standard': {
      version: 1,
      vendor: 'nautilus-mcp',
      validate: (value: unknown) =>
        value && typeof value === 'object' && !Array.isArray(value)
          ? { value: value as Record<string, unknown> }
          : { value: {} },
      jsonSchema: { input: toJson, output: toJson }
    }
  }
}
