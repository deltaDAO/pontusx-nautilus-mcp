import {
  type CredentialChallenge,
  CredentialPresentationError,
  type CredentialProvider,
  type OceanNodeClient,
  type WaltIdCredential,
  WaltIdCredentialProvider,
  WaltIdHttpWallet,
  WaltIdWalletError
} from '@deltadao/nautilus'
import { Inject, Injectable } from '@nestjs/common'
import type { Signer } from 'ethers'
import {
  AUDIT,
  type AuditFields,
  type AuditRecorder,
  type CredentialSummary,
  GATEWAY_CONFIG,
  type GatewayConfig,
  type Principal,
  SECRET_REGISTRY,
  type SecretRegistry,
  WALLET_SIGNER,
  type WalletSigner,
  type WaltIdService
} from '../../contracts.js'
import { assertTrustedRequest, nodeTrusted } from './allowlist.js'
import { decodeJwtPayload, issuerTrusted, summarizeCredential, validityProblem } from './credentials.js'
import { GuardedWaltIdWallet, type PresentationAttempt, presentationScope } from './guarded-wallet.js'

const REQUEST_TIMEOUT_MS = 30_000
const MAX_ERROR_TEXT = 200
const COMPACT_JWT = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/
const DID = /^did:[a-z0-9]+:[A-Za-z0-9._:%-]+$/

interface WalletCredentialDto {
  id?: unknown
  document?: unknown
  parsedDocument?: unknown
  deletedOn?: unknown
  pending?: unknown
}

/**
 * The organisation's walt.id wallet: Gaia-X credentials for nautilus presentations, and
 * their metadata for the agent. Raw credentials and the session token never leave this
 * module (docs/agent-architecture.md §2, threat model rows 7 and 8).
 */
@Injectable()
export class WaltIdIntegration implements WaltIdService {
  private readonly apiUrl: string
  private readonly http: WaltIdHttpWallet
  private readonly wallet: GuardedWaltIdWallet
  private walletId?: string

  constructor(
    @Inject(GATEWAY_CONFIG) private readonly config: GatewayConfig,
    @Inject(WALLET_SIGNER) private readonly signer: Signer,
    @Inject(AUDIT) private readonly audit: AuditRecorder,
    @Inject(SECRET_REGISTRY) private readonly registry: SecretRegistry
  ) {
    this.apiUrl = config.WALTID_URL.replace(/\/+$/, '')
    this.walletId = config.WALTID_WALLET_ID
    this.http = new WaltIdHttpWallet({ apiUrl: this.apiUrl })
    this.wallet = new GuardedWaltIdWallet(this.http, signer, {
      trustedVerifiers: config.TRUSTED_VERIFIERS,
      allowInsecure: config.ALLOW_INSECURE_HTTP,
      registry
    })
  }

  // #region presentations

  /**
   * A `CredentialProvider` for one node. Before nautilus's own checks run it requires the
   * challenge's node to be on `TRUSTED_NODES` and its request to point at a trusted
   * verifier; the guarded wallet checks the request again after resolving it. Only
   * configured Gaia-X types from trusted issuers that are currently valid are presented.
   * Every presentation, and every refusal, is audited as `credential.presented`.
   *
   * `signer` is left unset: nautilus logs in with the node client's signer, the gateway's
   * signer client, which the guarded wallet accepts only for the organisation's address.
   */
  credentialProvider(node: OceanNodeClient): CredentialProvider {
    const inner = new WaltIdCredentialProvider(node, {
      wallet: this.wallet,
      walletId: this.config.WALTID_WALLET_ID,
      did: this.config.WALTID_DID,
      allowInsecureTransport: this.config.ALLOW_INSECURE_HTTP,
      onSelectCredentials: (matches, definition) => this.selectCredentials(matches, definition)
    })

    return {
      present: (challenge) => this.present(inner, challenge)
    }
  }

  private async present(inner: CredentialProvider, challenge: CredentialChallenge): Promise<void> {
    const nodeUrl = challenge.node.nodeUri
    // The job this presentation belongs to: the signer client tracks it per async flow.
    const call = (this.signer as Partial<WalletSigner>).currentCallContext?.()
    const base: AuditFields = {
      action: 'credential.presented',
      outcome: 'denied',
      principal: call ? { sub: call.onBehalfOf.sub, username: call.onBehalfOf.username, clientId: 'worker' } : undefined,
      requestId: call?.requestId,
      did: challenge.asset.id,
      args: { serviceId: challenge.serviceId, nodeUrl, holderDid: this.config.WALTID_DID }
    }

    if (!nodeTrusted(nodeUrl, this.config.TRUSTED_NODES)) {
      const reason = `The node ${nodeUrl} is not a trusted node (TRUSTED_NODES); no credentials are presented for it.`
      await this.audit.record({ ...base, detail: reason })
      throw new CredentialPresentationError(reason, undefined, 'request-invalid')
    }

    let verifier: string
    try {
      verifier = assertTrustedRequest(challenge.redirectUri, this.config.TRUSTED_VERIFIERS, {
        allowInsecure: this.config.ALLOW_INSECURE_HTTP,
        requireDestination: false
      }).verifier
    } catch (error) {
      await this.audit.record({ ...base, detail: errorText(error) })
      throw error
    }

    const attempts: PresentationAttempt[] = []
    try {
      await presentationScope.run(attempts, () => inner.present(challenge))
    } catch (error) {
      const sent = attempts.at(-1)
      await this.audit.record({
        ...base,
        // Once the wallet was asked to post, the credentials may have reached the verifier.
        outcome: sent ? 'failed' : 'denied',
        credentialIds: sent?.credentialIds,
        verifier: sent?.verifier ?? verifier,
        args: { ...base.args, holderDid: sent?.holderDid ?? this.config.WALTID_DID },
        detail: errorText(error)
      })
      throw error
    }

    const sent = attempts.at(-1)
    await this.audit.record({
      ...base,
      outcome: 'succeeded',
      credentialIds: attempts.flatMap((attempt) => attempt.credentialIds),
      verifier: sent?.verifier ?? verifier,
      args: { ...base.args, holderDid: sent?.holderDid ?? this.config.WALTID_DID }
    })
  }

  /**
   * Which of the wallet's matches may be presented: a type in `GAIAX_CREDENTIAL_TYPES` or
   * one the presentation definition asks for (nautilus has already checked those against
   * the asset), an issuer on `GAIAX_TRUSTED_ISSUERS` when that is set, and valid now.
   */
  private async selectCredentials(matches: WaltIdCredential[], definition: unknown): Promise<WaltIdCredential[]> {
    const allowedTypes = new Set([...this.config.GAIAX_CREDENTIAL_TYPES, ...requestedTypes(definition)])
    const issuers = this.config.GAIAX_TRUSTED_ISSUERS
    return matches.filter((match) => {
      if (typeof match.document === 'string') this.registry.register(match.document)
      const summary = summarizeCredential(match.id, match.document, match.parsedDocument)
      if (!summary.types.some((type) => allowedTypes.has(type))) return false
      if (issuers.length && !issuerTrusted(summary.issuer, issuers)) return false
      return !validityProblem(summary)
    })
  }

  // #endregion

  // #region wallet API

  async listCredentials(): Promise<CredentialSummary[]> {
    return this.wallet.withSession(async (token) => {
      const walletId = await this.resolveWalletId(token)
      const list = await this.api<WalletCredentialDto[]>(
        `wallet/${encodeURIComponent(walletId)}/credentials?showDeleted=false&showPending=false`,
        { method: 'GET' },
        token
      )
      return (Array.isArray(list) ? list : [])
        .filter((credential) => typeof credential?.id === 'string' && !credential.deletedOn && credential.pending !== true)
        .map((credential) => {
          if (typeof credential.document === 'string') this.registry.register(credential.document)
          return summarizeCredential(credential.id as string, credential.document, credential.parsedDocument)
        })
    })
  }

  /**
   * Imports a signed VC JWT (admin page only). Uses its own short-lived session, logged out
   * afterwards, so the import never shares the session nautilus presents with.
   */
  async importCredential(jwt: string, associatedDid: string, admin: Principal): Promise<CredentialSummary> {
    const value = jwt.trim()
    this.registry.register(value)
    const principal = { sub: admin.sub, username: admin.username, clientId: admin.clientId }
    const fail = async (detail: string, outcome: AuditFields['outcome'] = 'denied'): Promise<never> => {
      await this.audit.record({ action: 'credential.imported', outcome, principal, detail })
      throw new Error(`Credential import refused: ${detail}`)
    }

    if (!admin.roles.includes('ocean:admin')) return fail('the ocean:admin role is required')
    if (!COMPACT_JWT.test(value) || !decodeJwtPayload(value)) return fail('not a compact signed VC JWT')
    if (!DID.test(associatedDid) || associatedDid.length > 512) return fail('the associated DID is not a DID')
    const preview = summarizeCredential('(new)', value)
    if (!preview.types.length) return fail('the JWT carries no credential type')
    const invalid = validityProblem(preview)
    if (invalid) return fail(`the credential is ${invalid}`)

    let session: { token: string } | undefined
    try {
      session = await this.http.authenticate(this.signer)
      if (!session?.token) throw new WaltIdWalletError('auth', 'walt.id returned no session token')
      this.registry.register(session.token)
      const walletId = await this.resolveWalletId(session.token)
      const stored = await this.api<WalletCredentialDto>(
        `wallet/${encodeURIComponent(walletId)}/credentials/import`,
        { method: 'POST', body: JSON.stringify({ jwt: value, associated_did: associatedDid }) },
        session.token
      )
      const id = typeof stored?.id === 'string' ? stored.id : preview.id
      const summary = summarizeCredential(id, stored?.document ?? value, stored?.parsedDocument)
      await this.audit.record({
        action: 'credential.imported',
        outcome: 'succeeded',
        principal,
        credentialIds: [summary.id],
        detail: `types ${summary.types.join(', ')}; issuer ${summary.issuer ?? 'unknown'}; holder ${associatedDid}`
      })
      return summary
    } catch (error) {
      if (error instanceof Error && error.message.startsWith('Credential import refused')) throw error
      return fail(errorText(error), 'failed')
    } finally {
      if (session?.token) await this.http.logout(session.token).catch(() => undefined)
    }
  }

  async health(): Promise<{ ok: boolean; detail: string }> {
    try {
      const walletId = await this.wallet.withSession((token) => this.resolveWalletId(token))
      const issues: string[] = []
      if (!this.config.TRUSTED_VERIFIERS.length) issues.push('TRUSTED_VERIFIERS is empty, so nothing can be presented')
      if (!this.config.GAIAX_TRUSTED_ISSUERS.length) issues.push('GAIAX_TRUSTED_ISSUERS is empty')
      return {
        ok: true,
        detail: [`logged in, wallet ${walletId}`, ...issues].join('; ')
      }
    } catch (error) {
      return { ok: false, detail: errorText(error) }
    }
  }

  // #endregion

  // #region helpers

  private async resolveWalletId(token: string): Promise<string> {
    if (this.walletId) return this.walletId
    const wallets = await this.http.listWallets(token)
    const first = wallets[0]?.id
    if (!first) throw new WaltIdWalletError('wallet/accounts/wallets', 'this walt.id account owns no wallet')
    this.walletId = first
    return first
  }

  /**
   * A wallet-API call nautilus's client does not offer (credential list, import). Same
   * base URL, bearer session, no redirects; error text is redacted and bounded.
   */
  private async api<T>(path: string, init: RequestInit, token: string): Promise<T> {
    let response: Response
    try {
      response = await fetch(`${this.apiUrl}/wallet-api/${path}`, {
        ...init,
        redirect: 'error',
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
        headers: { 'Content-Type': 'application/json', Accept: 'application/json', Authorization: `Bearer ${token}` }
      })
    } catch (error) {
      throw new WaltIdWalletError(pathOnly(path), errorText(error))
    }
    const text = await response.text()
    if (!response.ok) {
      const said = this.registry.redact(text.replace(/[\u0000-\u001f\u007f]/g, ' ')).text.slice(0, MAX_ERROR_TEXT)
      throw new WaltIdWalletError(pathOnly(path), said || `HTTP ${response.status}`, response.status)
    }
    try {
      return JSON.parse(text) as T
    } catch {
      throw new WaltIdWalletError(pathOnly(path), 'the answer is not JSON', response.status)
    }
  }

  // #endregion
}

function pathOnly(path: string): string {
  return path.split('?')[0]
}

function errorText(error: unknown): string {
  return (error instanceof Error ? error.message : String(error)).slice(0, 500)
}

/** Input descriptor ids of a presentation definition (walt.id names them after the type). */
function requestedTypes(definition: unknown): string[] {
  const descriptors = (definition as { input_descriptors?: unknown } | null)?.input_descriptors
  return Array.isArray(descriptors)
    ? descriptors
        .map((descriptor) => (descriptor as { id?: unknown } | null)?.id)
        .filter((id): id is string => typeof id === 'string')
    : []
}
