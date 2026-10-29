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
      title: 'Check the Gaia-X participant credentials',
      description:
        "Checks the organisation's own Gaia-X participant credentials in its wallet: required types present, not " +
        'expired, from a trusted issuer, and a compliance credential present. Returns named pass/fail checks. Does ' +
        'not contact the Gaia-X clearing house.',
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
