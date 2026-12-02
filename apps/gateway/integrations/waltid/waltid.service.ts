import {
  type AccessKeyAccount,
  AccessKeyTokenSource,
  type CredentialChallenge,
  type CredentialProvider,
  type WalletApi2AccessKeyOptions,
  WalletApi2CredentialProvider
} from '@deltadao/nautilus'
import { Inject, Injectable, type OnModuleDestroy } from '@nestjs/common'
import type { Signer } from 'ethers'
import {
  type AccessKeyScope,
  AUDIT,
  type AuditFields,
  type AuditRecorder,
  GATEWAY_CONFIG,
  type GatewayConfig,
  SECRET_REGISTRY,
  type SecretRegistry,
  WALLET_SIGNER,
  type WalletSigner,
  type WaltIdService
} from '../../contracts.js'
import {
  actorFor,
  guardChallenge,
  type PresentationContext,
  type PresentationPolicy,
  presentationScope,
  selectCredentials
} from './presentation.js'

/** An access key that ends within this many days is reported by `health()`. */
const EXPIRY_WARNING_DAYS = 14

export type AccessKeyProvider = WalletApi2CredentialProvider & { readonly tokenSource: AccessKeyTokenSource }

/**
 * The organisation's walt.id wallet-api2, reached with the organisation's access key
 * (`pxk_...`) through the wallet UI's API gateway (`<PONTUSX_WALLET_URL>/api/gateway`).
 * nautilus exchanges the key for short-lived, DPoP-bound tokens and presents with them; the
 * key, the tokens and every credential document stay inside nautilus and the wallet
 * (docs/agent-architecture.md §2, threat model rows 7 and 8).
 *
 * The key's scope, set by an organisation admin on the wallet UI, decides which wallet it
 * acts from and which credentials it may present. On top of that the gateway presents only
 * for nodes on TRUSTED_NODES, to verifiers on TRUSTED_VERIFIERS, and audits every
 * presentation and refusal as `credential.presented`.
 */
@Injectable()
export class WaltIdIntegration implements WaltIdService, OnModuleDestroy {
  private readonly policy: PresentationPolicy
  private inner?: Promise<AccessKeyProvider>

  constructor(
    @Inject(GATEWAY_CONFIG) private readonly config: GatewayConfig,
    @Inject(WALLET_SIGNER) private readonly signer: Signer & WalletSigner,
    @Inject(AUDIT) private readonly audit: AuditRecorder,
    @Inject(SECRET_REGISTRY) registry: SecretRegistry
  ) {
    this.policy = {
      trustedNodes: config.TRUSTED_NODES,
      trustedVerifiers: config.TRUSTED_VERIFIERS,
      allowInsecure: config.ALLOW_INSECURE_HTTP
    }
    // Belt and braces: the output guard also redacts every pxk_ value by its shape.
    registry.register(config.PONTUSX_ACCESS_KEY)
  }

  // #region provider

  /** How nautilus's provider is made; tests replace it. */
  protected createProvider(options: WalletApi2AccessKeyOptions): AccessKeyProvider {
    return WalletApi2CredentialProvider.withAccessKey(options)
  }

  /**
   * nautilus's provider, made at first use: it is pinned to the organisation wallet's
   * address, which only the signer knows. Pinning makes the key act from that wallet only,
   * and lets `check()` answer for a key with several wallets.
   */
  private provider(): Promise<AccessKeyProvider> {
    this.inner ??= (async () => {
      const c = this.config
      return this.createProvider({
        gateway: AccessKeyTokenSource.gatewayUrl(c.PONTUSX_WALLET_URL),
        ...(c.PONTUSX_ACCESS_KEY_FILE ? { accessKeyFile: c.PONTUSX_ACCESS_KEY_FILE } : { accessKey: c.PONTUSX_ACCESS_KEY }),
        address: await this.signer.getAddress(),
        ...(c.PONTUSX_ORGANIZATION ? { organization: c.PONTUSX_ORGANIZATION } : {}),
        actor: () => actorFor(this.signer.currentCallContext()?.onBehalfOf.sub),
        allowInsecureTransport: c.ALLOW_INSECURE_HTTP,
        onSelectCredentials: (matches, preview) => selectCredentials(matches, preview, this.policy)
      })
    })().catch((error) => {
      this.inner = undefined
      throw error
    })
    return this.inner
  }

  credentialProvider(): CredentialProvider {
    return {
      prepare: async (context) => {
        const inner = await this.provider()
        await inner.prepare(context)
      },
      present: (challenge) => this.present(challenge)
    }
  }

  private async present(challenge: CredentialChallenge): Promise<void> {
    // The job this presentation belongs to: the signer client tracks it per async flow.
    const call = this.signer.currentCallContext()
    const base: AuditFields = {
      action: 'credential.presented',
      outcome: 'denied',
      principal: call ? { sub: call.onBehalfOf.sub, username: call.onBehalfOf.username, clientId: 'worker' } : undefined,
      requestId: call?.requestId,
      did: challenge.asset.id,
      args: { serviceId: challenge.serviceId, nodeUrl: challenge.node.nodeUri }
    }

    let verifier: string
    try {
      verifier = guardChallenge(challenge, this.policy)
    } catch (error) {
      await this.audit.record({ ...base, detail: errorText(error) })
      throw error
    }

    const context: PresentationContext = { challenge, attempts: [] }
    try {
      const inner = await this.provider()
      await presentationScope.run(context, () => inner.present(challenge))
    } catch (error) {
      const sent = context.attempts.at(-1)
      await this.audit.record({
        ...base,
        // Once the wallet was asked to submit, the credentials may have reached the verifier.
        outcome: sent ? 'failed' : 'denied',
        credentialIds: sent?.credentialIds,
        verifier: sent?.verifier ?? verifier,
        args: { ...base.args, holderDid: sent?.holderDid },
        detail: errorText(error)
      })
      throw error
    }

    const sent = context.attempts.at(-1)
    await this.audit.record({
      ...base,
      outcome: 'succeeded',
      credentialIds: sent?.credentialIds,
      verifier: sent?.verifier ?? verifier,
      args: { ...base.args, holderDid: sent?.holderDid }
    })
  }

  // #endregion

  // #region key scope

  async keyScope(): Promise<AccessKeyScope> {
    const inner = await this.provider()
    return toScope(await inner.tokenSource.check())
  }

  async health(): Promise<{ ok: boolean; detail: string }> {
    let scope: AccessKeyScope
    try {
      scope = await this.keyScope()
    } catch (error) {
      return { ok: false, detail: errorText(error) }
    }
    const problems: string[] = []
    const notes: string[] = []
    if (!scope.scopes.includes('present')) problems.push('the key may not present credentials')
    if (!scope.credentialIds.length) problems.push('the key has no credentials in its scope')
    if (!this.config.TRUSTED_VERIFIERS.length) problems.push('TRUSTED_VERIFIERS is empty, so nothing can be presented')
    const days = (Date.parse(scope.expiresAt) - Date.now()) / 86_400_000
    if (Number.isFinite(days) && days < EXPIRY_WARNING_DAYS)
      notes.push(`the key expires ${scope.expiresAt}; ask an admin to rotate it`)
    if (!scope.unboundRequests)
      notes.push("the key may not answer unbound requests, which today's nodes send for Gaia-X (jwt_vc_json) sessions")
    const detail = [
      `access key ${scope.keyId} (${scope.keyName}) of ${scope.organization}, wallet ${scope.walletId} for ${scope.address}`,
      `${scope.credentialIds.length} credential(s) in scope`,
      ...problems,
      ...notes
    ].join('; ')
    return { ok: problems.length === 0, detail }
  }

  // #endregion

  /** Ends this process's live token, so it stops counting toward the key's live tokens now. */
  async onModuleDestroy(): Promise<void> {
    const inner = await this.inner?.catch(() => undefined)
    await inner?.tokenSource.revoke(AbortSignal.timeout(5_000)).catch(() => undefined)
  }
}

export function toScope(account: AccessKeyAccount): AccessKeyScope {
  return {
    keyId: account.keyId,
    keyName: account.keyName,
    organization: account.organization,
    walletId: account.walletId,
    address: account.address,
    scopes: [...account.scopes],
    expiresAt: account.expiresAt,
    credentialIds: [...account.credentialIds],
    presentAsOrg: account.presentAsOrg,
    ddoSigning: account.ddoSigning,
    unboundRequests: account.unboundRequests
  }
}

function errorText(error: unknown): string {
  return (error instanceof Error ? error.message : String(error)).slice(0, 500)
}
