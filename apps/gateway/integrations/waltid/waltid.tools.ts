import { Inject, Injectable, type OnModuleInit } from '@nestjs/common'
import { z } from 'zod'
import { TOOLS, type ToolRegistry, WALTID, type WaltIdService } from '../../contracts.js'

/**
 * Registers `list_credentials`: what the organisation's access key may present (credential
 * ids and the key's rights), never a credential document, the key or a token.
 */
@Injectable()
export class WaltIdTools implements OnModuleInit {
  constructor(
    @Inject(TOOLS) private readonly tools: ToolRegistry,
    @Inject(WALTID) private readonly waltid: WaltIdService
  ) {}

  onModuleInit(): void {
    this.tools.register({
      name: 'list_credentials',
      title: "List the organisation's presentable credentials",
      description:
        "Lists what the organisation's wallet access key may present: the verifiable credentials in its scope (for " +
        'example Gaia-X participant credentials) with issuer, format and store when the key may read the credential ' +
        'list (otherwise their ids only), the wallet and address it acts from, its rights and its expiry. An ' +
        'organisation admin sets the scope in the wallet UI. The credentials themselves, their subjects and their ' +
        'contents are never returned.',
      role: 'ocean:read',
      annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
      input: z.object({}),
      handler: async () => {
        const [scope, listing] = await Promise.all([this.waltid.keyScope(), this.waltid.listCredentials()])
        return {
          kind: 'result',
          data: {
            count: scope.credentialIds.length,
            credentialIds: scope.credentialIds,
            ...(listing.readable ? { credentials: listing.credentials } : { credentialDetails: listing.reason }),
            key: {
              id: scope.keyId,
              name: scope.keyName,
              organization: scope.organization,
              walletId: scope.walletId,
              address: scope.address,
              rights: scope.scopes,
              presentAsOrganisation: scope.presentAsOrg,
              answersUnboundRequests: scope.unboundRequests,
              expiresAt: scope.expiresAt
            }
          }
        }
      }
    })
  }
}
