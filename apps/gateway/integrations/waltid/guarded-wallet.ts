import { AsyncLocalStorage } from 'node:async_hooks'
import {
  type PresentationResult,
  type WaltIdCredential,
  type WaltIdDidRef,
  type WaltIdKeyRef,
  type WaltIdSession,
  type WaltIdWallet,
  WaltIdWalletError,
  type WaltIdWalletRef
} from '@deltadao/nautilus'
import type { Signer } from 'ethers'
import type { SecretRegistry } from '../../contracts.js'
import { assertTrustedRequest } from './allowlist.js'

/** One presentation the wallet was asked to send, recorded before it is sent. */
export interface PresentationAttempt {
  credentialIds: string[]
  /** Host the presentation is posted to. */
  verifier: string
  holderDid: string
}

/**
 * Per-`present()` scope, so concurrent presentations through the one shared wallet are
 * attributed to the challenge that caused them.
 */
export const presentationScope = new AsyncLocalStorage<PresentationAttempt[]>()

export interface GuardedWaltIdWalletOptions {
  /** `TRUSTED_VERIFIERS`. */
  trustedVerifiers: readonly string[]
  /** `ALLOW_INSECURE_HTTP`: accept http:// verifier URLs (development only). */
  allowInsecure: boolean
  registry: SecretRegistry
}

function isUnauthorized(error: unknown): boolean {
  return error instanceof WaltIdWalletError && error.status === 401
}

/**
 * The walt.id wallet as the gateway lets nautilus use it.
 *
 * - **One session.** `authenticate()` hands out a cached session; a new web3 login happens
 *   only when there is none, when `isSessionValid` said the cached one is not, or after a
 *   401, and concurrent logins are serialised into one. The token lives in this object's
 *   memory only and is registered with the output guard.
 * - **The organisation's key only.** It logs in with the configured wallet signer and
 *   refuses a signer of another address.
 * - **No signing.** `sign()` would sign with the wallet's did:web key; it always throws.
 * - **Trusted verifiers only.** Every request the wallet resolves or answers is checked
 *   against `TRUSTED_VERIFIERS` (request_uri, response_uri, presentation_definition_uri,
 *   redirect_uri and a URL client_id), before and after resolving.
 * - Every presentation is recorded in `presentationScope` before it is sent.
 */
export class GuardedWaltIdWallet implements WaltIdWallet {
  private session?: WaltIdSession
  private login?: Promise<WaltIdSession>

  constructor(
    private readonly inner: WaltIdWallet,
    private readonly signer: Signer,
    private readonly options: GuardedWaltIdWalletOptions
  ) {}

  // #region session

  async authenticate(signer: Signer): Promise<WaltIdSession> {
    if (signer !== this.signer) {
      const [requested, own] = await Promise.all([signer.getAddress(), this.signer.getAddress()])
      if (requested.toLowerCase() !== own.toLowerCase())
        throw new WaltIdWalletError('auth', 'the gateway logs in to walt.id with the organisation wallet only')
    }
    return this.session ?? this.relogin()
  }

  /**
   * A fresh login, shared by everyone who asks while it runs. With `stale`, a login is
   * skipped if the cached session already replaced that token.
   */
  private relogin(stale?: string): Promise<WaltIdSession> {
    if (this.login) return this.login
    if (stale !== undefined && this.session && this.session.token !== stale) return Promise.resolve(this.session)

    this.session = undefined
    this.login = (async () => {
      const session = await this.inner.authenticate(this.signer)
      if (!session?.token) throw new WaltIdWalletError('auth', 'walt.id returned no session token')
      this.options.registry.register(session.token)
      this.session = session
      return session
    })().finally(() => {
      this.login = undefined
    })
    return this.login
  }

  async isSessionValid(token: string): Promise<boolean> {
    const valid = await this.inner.isSessionValid(token)
    if (!valid && this.session?.token === token) this.session = undefined
    return valid
  }

  async logout(token: string): Promise<void> {
    if (this.session?.token === token) this.session = undefined
    await this.inner.logout(token)
  }

  /** Runs `call` with the current token, and once more with a new session after a 401. */
  async withSession<T>(call: (token: string) => Promise<T>): Promise<T> {
    const session = this.session ?? (await this.relogin())
    return this.retry(session.token, call)
  }

  private async retry<T>(token: string, call: (token: string) => Promise<T>): Promise<T> {
    try {
      return await call(token)
    } catch (error) {
      if (!isUnauthorized(error)) throw error
      if (this.session?.token === token) this.session = undefined
      const fresh = await this.relogin(token)
      return call(fresh.token)
    }
  }

  // #endregion

  // #region read-only calls

  listWallets(token: string): Promise<WaltIdWalletRef[]> {
    return this.retry(token, (t) => this.inner.listWallets(t))
  }

  listKeys(walletId: string, token: string): Promise<WaltIdKeyRef[]> {
    return this.retry(token, (t) => this.inner.listKeys(walletId, t))
  }

  listDids(walletId: string, token: string): Promise<WaltIdDidRef[]> {
    return this.retry(token, (t) => this.inner.listDids(walletId, t))
  }

  matchCredentials(walletId: string, presentationDefinition: unknown, token: string): Promise<WaltIdCredential[]> {
    return this.retry(token, async (t) => {
      const matches = await this.inner.matchCredentials(walletId, presentationDefinition, t)
      // The documents are raw credential JWTs: make sure nothing downstream can echo them.
      for (const match of matches) if (typeof match.document === 'string') this.options.registry.register(match.document)
      return matches
    })
  }

  unmatchedCredentials(walletId: string, presentationDefinition: unknown, token: string): Promise<unknown[]> {
    return this.retry(token, (t) => this.inner.unmatchedCredentials(walletId, presentationDefinition, t))
  }

  // #endregion

  /** Disabled: the did:web key must not sign anything the gateway asks for. */
  async sign(): Promise<string> {
    throw new WaltIdWalletError('sign', 'signing with the wallet key is disabled in the gateway')
  }

  // #region presentation

  async resolvePresentationRequest(walletId: string, request: string, token: string): Promise<string> {
    const check = { allowInsecure: this.options.allowInsecure }
    assertTrustedRequest(request, this.options.trustedVerifiers, { ...check, requireDestination: false })
    const resolved = await this.retry(token, (t) => this.inner.resolvePresentationRequest(walletId, request, t))
    // The resolved request is what the wallet acts on: its response_uri may differ.
    assertTrustedRequest(resolved, this.options.trustedVerifiers, { ...check, requireDestination: true })
    return resolved
  }

  async usePresentationRequest(
    walletId: string,
    did: string,
    presentationRequest: string,
    selectedCredentials: string[],
    token: string,
    disclosures?: Record<string, string>
  ): Promise<PresentationResult> {
    const { verifier } = assertTrustedRequest(presentationRequest, this.options.trustedVerifiers, {
      allowInsecure: this.options.allowInsecure,
      requireDestination: true
    })
    presentationScope.getStore()?.push({ credentialIds: [...selectedCredentials], verifier, holderDid: did })
    return this.retry(token, (t) =>
      this.inner.usePresentationRequest(walletId, did, presentationRequest, selectedCredentials, t, disclosures)
    )
  }

  // #endregion
}
