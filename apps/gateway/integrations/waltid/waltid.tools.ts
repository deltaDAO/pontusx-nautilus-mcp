import { Inject, Injectable, type OnModuleInit } from '@nestjs/common'
import { z } from 'zod'
import { TOOLS, type ToolRegistry, WALTID, type WaltIdService } from '../../contracts.js'

/** Registers `list_credentials`: metadata of the organisation's credentials, never the JWTs. */
@Injectable()
export class WaltIdTools implements OnModuleInit {
  constructor(
    @Inject(TOOLS) private readonly tools: ToolRegistry,
    @Inject(WALTID) private readonly waltid: WaltIdService
  ) {}

  onModuleInit(): void {
    this.tools.register({
      name: 'list_credentials',
      title: "List the organisation's credentials",
      description:
        "Lists the verifiable credentials (for example Gaia-X participant credentials) in the organisation's " +
        'walt.id wallet: id, types, issuer and validity. The credentials themselves are never returned.',
      role: 'ocean:read',
      annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
      input: z.object({}),
      handler: async () => {
        const credentials = await this.waltid.listCredentials()
        return { kind: 'result', data: { count: credentials.length, credentials } }
      }
    })
  }
}
