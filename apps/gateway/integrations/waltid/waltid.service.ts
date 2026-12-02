import {
  type AccessKeyAccount,
  AccessKeyTokenSource,
  type CredentialChallenge,
  CredentialPresentationError,
  type CredentialProvider,
  PolicyDeniedError,
  type WalletApi2AccessKeyOptions,
  WalletApi2CredentialProvider,
  WalletApi2CredentialReader,
  type WalletApi2CredentialReaderAccessKeyOptions,
  WaltIdWalletError
} from '@deltadao/nautilus'
import { Inject, Injectable, type OnModuleDestroy } from '@nestjs/common'
import type { Signer } from 'ethers'
import {
  type AccessKeyScope,
  AUDIT,
  type AuditFields,
  type AuditRecorder,
  type CredentialListing,
  GATEWAY_CONFIG,
  type GatewayConfig,
  SECRET_REGISTRY,
  type SecretRegistry,
  WALLET_SIGNER,
  type WalletSigner,
  type WaltIdService
} from '../../contracts.js'
import { nodeTrusted } from './allowlist.js'
import {
  actorFor,
  displayIssuer,
  guardChallenge,
  type PresentationContext,
  type PresentationPolicy,
  presentationScope,
  selectCredentials,
  untrustedText
} from './presentation.js'

/** An access key that ends within this many days is reported by `health()`. */
const EXPIRY_WARNING_DAYS = 14
/**
 * How long `keyScope()` reuses the key's scope. `check()` asks the gateway every time and
 * clears nautilus's memory of refusals, so an agent looping on `list_credentials` would
 * otherwise send the key to the wallet gateway on every call.
 */
const SCOPE_TTL_MS = 30_000

export type AccessKeyProvider = WalletApi2CredentialProvider & { readonly tokenSource: AccessKeyTokenSource }
export type AccessKeyReader = WalletApi2CredentialReader & { readonly tokenSource: AccessKeyTokenSource }

/**
 * Codes with which the gateway says the key lacks the "Read credential list" right.
 * nautilus's own `scope_not_requested` (the reader's token never asked for the scope) is a
 * gateway bug, not the admin's to fix, so it stays an error.
 */
const READ_NOT_ALLOWED = new Set(['scope_not_enabled', 'invalid_scope'])

/** Longest credential id, and format or store passed on from the wallet's metadata. */
const MAX_ID = 120
const MAX_SHORT = 40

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
 * presentation and refusal as `credential.presented`: a `requested` row before the wallet
 * submits (no row, no presentation), then the outcome.
 */
@Injectable()
export class WaltIdIntegration implements WaltIdService, OnModuleDestroy {
  private readonly policy: PresentationPolicy
  private inner?: Promise<AccessKeyProvider>
  private reader?: Promise<AccessKeyReader>
  private scope?: { value: Promise<AccessKeyScope>; until: number }
  private listing?: { value: Promise<CredentialListing>; until: number; scopeKey: string }

  constructor(
    @Inject(GATEWAY_CONFIG) private readonly config: GatewayConfig,
    @Inject(WALLET_SIGNER) private readonly signer: Signer & WalletSigner,
    @Inject(AUDIT) private readonly audit: AuditRecorder,
    @Inject(SECRET_REGISTRY) registry: SecretRegistry
  ) {
    this.policy = {
      trustedNodes: config.TRUSTED_NODES,
      trustedVerifiers: config.TRUSTED_VERIFIERS,
      allowInsecure: config.ALLOW_INSECURE_HTTP,
      trustedIssuers: config.GAIAX_TRUSTED_ISSUERS
    }
    // An inline key is also redacted as an exact value, for the life of the process. A key
    // from PONTUSX_ACCESS_KEY_FILE is never read here (nautilus reads it, and again after a
    // rotation), so for it the output guard's pxk_ shape rules (plain and base64) are the
    // only redaction. nautilus itself never logs it.
    if (config.PONTUSX_ACCESS_KEY) registry.register(config.PONTUSX_ACCESS_KEY, { permanent: true })
  }

  // #region provider

  /** How nautilus's provider is made; tests replace it. */
  protected createProvider(options: WalletApi2AccessKeyOptions): AccessKeyProvider {
    return WalletApi2CredentialProvider.withAccessKey(options)
  }

  /** How nautilus's credential reader is made; tests replace it. */
  protected createReader(options: WalletApi2CredentialReaderAccessKeyOptions): AccessKeyReader {
    return WalletApi2CredentialReader.withAccessKey(options)
  }

  /**
   * The options both nautilus clients share: the gateway, the key, the organisation wallet's
   * address (which only the signer knows; pinning makes the key act from that wallet only,
   * and lets `check()` answer for a key with several wallets), the organisation and the
   * actor.
   */
  private async keyOptions(): Promise<WalletApi2CredentialReaderAccessKeyOptions> {
    const c = this.config
    return {
      gateway: AccessKeyTokenSource.gatewayUrl(c.PONTUSX_WALLET_URL),
      ...(c.PONTUSX_ACCESS_KEY_FILE ? { accessKeyFile: c.PONTUSX_ACCESS_KEY_FILE } : { accessKey: c.PONTUSX_ACCESS_KEY }),
      address: await this.signer.getAddress(),
      ...(c.PONTUSX_ORGANIZATION ? { organization: c.PONTUSX_ORGANIZATION } : {}),
      actor: () => actorFor(this.signer.currentCallContext()?.onBehalfOf.sub),
      allowInsecureTransport: c.ALLOW_INSECURE_HTTP
    }
  }

  /** nautilus's provider (token scope `present`), made at first use. */
  private provider(): Promise<AccessKeyProvider> {
    this.inner ??= (async () =>
      this.createProvider({
        ...(await this.keyOptions()),
        onSelectCredentials: (matches, preview) => selectCredentials(matches, preview, this.policy)
      }))().catch((error) => {
      this.inner = undefined
      throw error
    })
    return this.inner
  }

  /**
   * nautilus's credential reader, made at first use. It holds a token of its own with only
   * the scope `read_credentials`, so a key without that right still presents.
   */
  private credentialReader(): Promise<AccessKeyReader> {
    this.reader ??= (async () => this.createReader(await this.keyOptions()))().catch((error) => {
      this.reader = undefined
      throw error
    })
    return this.reader
  }

  credentialProvider(): CredentialProvider {
    return {
      // Before nautilus opens a session at the node: an untrusted node gets no session and no token.
      prepare: async (context) => {
        if (!nodeTrusted(context.node.nodeUri, this.policy.trustedNodes)) {
          const reason = `The node ${context.node.nodeUri} is not a trusted node (TRUSTED_NODES); no credentials are presented for it.`
          await this.recordBestEffort({ ...this.auditBase(context), detail: reason })
          throw new CredentialPresentationError(reason, undefined, 'request-invalid')
        }
        const inner = await this.provider()
        await inner.prepare(context)
      },
      present: (challenge) => this.present(challenge)
    }
  }

  /**
   * The `credential.presented` record of one presentation, as `denied` until it says
   * otherwise, for the job the signer client tracks in this async flow.
   */
  private auditBase(target: Pick<CredentialChallenge, 'asset' | 'serviceId' | 'node'>): AuditFields {
    const call = this.signer.currentCallContext()
    return {
      action: 'credential.presented',
      outcome: 'denied',
      principal: call ? { sub: call.onBehalfOf.sub, username: call.onBehalfOf.username, clientId: 'worker' } : undefined,
      requestId: call?.requestId,
      did: target.asset.id,
      args: { serviceId: target.serviceId, nodeUrl: target.node.nodeUri }
    }
  }

  private async present(challenge: CredentialChallenge): Promise<void> {
    const base = this.auditBase(challenge)

    let verifier: string
    try {
      verifier = guardChallenge(challenge, this.policy)
    } catch (error) {
      await this.recordBestEffort({ ...base, detail: errorText(error) })
      throw error
    }

    const context: PresentationContext = {
      challenge,
      attempts: [],
      // Written before the wallet submits; if it fails, the wallet is told to decline.
      recordAttempt: (attempt) =>
        this.audit.record({
          ...base,
          outcome: 'requested',
          credentialIds: attempt.credentialIds,
          verifier: attempt.verifier,
          args: { ...base.args, holderDid: attempt.holderDid },
          detail: 'The wallet is asked to submit these credentials.'
        })
    }
    try {
      const inner = await this.provider()
      await presentationScope.run(context, () => inner.present(challenge))
    } catch (error) {
      const sent = context.attempts.at(-1)
      await this.recordBestEffort({
        ...base,
        // Once the wallet was asked to submit, the credentials may have reached the verifier.
        outcome: sent ? 'failed' : 'denied',
        credentialIds: sent?.credentialIds,
        verifier: sent?.verifier ?? verifier,
        args: { ...base.args, holderDid: sent?.holderDid },
        detail: errorText(error)
      })
      // A verifier can refuse the wallet before the node has recorded the outcome.
      if (error instanceof CredentialPresentationError && error.reason === 'verifier-rejected')
        throw new PolicyDeniedError({
          nodeUri: challenge.node.nodeUri,
          did: challenge.asset.id,
          serviceId: challenge.serviceId,
          consumerAddress: challenge.consumerAddress,
          source: 'ssi',
          reason: 'The verifier rejected the presentation.',
          cause: error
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

  /**
   * Audits a refusal or failure that is about to be thrown. If the audit write fails too, the
   * original error is still the one thrown; the recorder has logged the lost row.
   */
  private async recordBestEffort(event: AuditFields): Promise<void> {
    await this.audit.record(event).catch(() => undefined)
  }

  // #endregion

  // #region key scope

  /** What the key may do, asked at most every SCOPE_TTL_MS; a failure is not reused. */
  keyScope(): Promise<AccessKeyScope> {
    const now = Date.now()
    if (this.scope && this.scope.until > now) return this.scope.value
    const value = (async () => toScope(await (await this.provider()).tokenSource.check()))()
    const entry = { value, until: now + SCOPE_TTL_MS }
    this.scope = entry
    value.catch(() => {
      if (this.scope === entry) this.scope = undefined
    })
    return value
  }

  /**
   * Issuer, format and store of the credentials in `scope`, asked at most every
   * SCOPE_TTL_MS and again as soon as the scope names other credentials; a failure is not
   * reused. Only credentials in `scope` are returned, so the list never shows one the key
   * may no longer present. wallet-api2 lists only the key's credentials, as metadata without
   * subject or label; each value is cut to one short line (`untrustedText`), and an issuer
   * that is not a plain DID or https URL is replaced (`displayIssuer`). A key without
   * the "Read credential list" right gives `readable: false` instead of an error, so the
   * tools still show the credential ids.
   */
  listCredentials(scope: Pick<AccessKeyScope, 'keyId' | 'credentialIds'>): Promise<CredentialListing> {
    const now = Date.now()
    const scopeKey = JSON.stringify([scope.keyId, [...scope.credentialIds].sort()])
    if (this.listing && this.listing.until > now && this.listing.scopeKey === scopeKey) return this.listing.value
    const inScope = new Set(scope.credentialIds)
    const value = (async (): Promise<CredentialListing> => {
      try {
        const credentials = await (await this.credentialReader()).listCredentials()
        return {
          readable: true,
          credentials: credentials
            .filter(({ id }) => inScope.has(id))
            .map(({ id, format, issuer, store, addedAt }) => ({
              id: untrustedText(id, MAX_ID),
              format: untrustedText(String(format), MAX_SHORT),
              ...(issuer ? { issuer: displayIssuer(issuer) } : {}),
              ...(store ? { store: untrustedText(store, MAX_SHORT) } : {}),
              ...(addedAt ? { addedAt: untrustedText(addedAt, MAX_SHORT) } : {})
            }))
        }
      } catch (error) {
        if (error instanceof WaltIdWalletError && error.code && READ_NOT_ALLOWED.has(error.code))
          return {
            readable: false,
            reason:
              'the access key may not read the credential list; an admin turns on "Read credential list" for it (wallet UI: Access keys, the key, Edit)'
          }
        throw error
      }
    })()
    const entry = { value, until: now + SCOPE_TTL_MS, scopeKey }
    this.listing = entry
    value.catch(() => {
      if (this.listing === entry) this.listing = undefined
    })
    return value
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

  /** Ends this process's live tokens, so they stop counting toward the key's live tokens now. */
  async onModuleDestroy(): Promise<void> {
    const sources = await Promise.all([this.inner?.catch(() => undefined), this.reader?.catch(() => undefined)])
    await Promise.all(
      sources.map((source) => source?.tokenSource.revoke(AbortSignal.timeout(5_000)).catch(() => undefined))
    )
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
