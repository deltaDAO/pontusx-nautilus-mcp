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
        'that trusted issuers are configured. Returns `ok` (no check failed), a `summary` line and named checks, each ' +
        'with status pass, fail, warn (a finding that does not decide ok), info (for information only, not a pass) or ' +
        'skipped (not checked; detail says why). When the key may read its credential list, an informational check ' +
        'compares the issuer the wallet stored for each credential with the trusted issuers: unverified metadata, so ' +
        'it is warn when none is trusted and info, never pass, when one is. ' +
        "Signature, credential types, validity and issuer are checked by the node's verifier at each presentation. " +
        'Report skipped checks as not checked and info checks as information, not as passed. Does not contact the Gaia-X clearing house.',
      role: 'ocean:read',
      annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
      input: z.object({}),
      handler: async () => {
        const result = await this.gaiax.verifyOwnParticipant()
        return { kind: 'result', data: { ...result } }
      }
    })
  }
}
