import { Inject, Injectable, type OnModuleInit } from '@nestjs/common'
import { z } from 'zod'
import { GAIAX, type GaiaXService, TOOLS, type ToolRegistry } from '../../contracts.js'

/** Registers `verify_gaiax_participant`: named checks of the organisation's credentials. */
@Injectable()
export class GaiaXTools implements OnModuleInit {
  constructor(
    @Inject(TOOLS) private readonly tools: ToolRegistry,
    @Inject(GAIAX) private readonly gaiax: GaiaXService
  ) {}

  onModuleInit(): void {
    this.tools.register({
      name: 'verify_gaiax_participant',
      title: 'Check the Gaia-X participant setup',
      description:
        "Checks that the organisation's wallet access key can present for Gaia-X gated assets: the key works, may " +
        'present, has credentials in its scope and may answer the unbound requests nodes send for Gaia-X sessions, and ' +
        'that trusted issuers are configured and, when the key may read its credential list, that its credentials come ' +
        'from them. Returns named pass/fail checks. Credential types and validity are checked by the node\'s verifier ' +
        'at each presentation. Does not contact the Gaia-X clearing house.',
      role: 'ocean:read',
      annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
      input: z.object({}),
      handler: async () => {
        const result = await this.gaiax.verifyOwnParticipant()
        return { kind: 'result', data: result }
      }
    })
  }
}
