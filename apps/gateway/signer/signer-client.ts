import { AsyncLocalStorage } from 'node:async_hooks'
import {
  AbstractSigner,
  getAddress,
  hexlify,
  type Provider,
  resolveAddress,
  toQuantity,
  type TransactionRequest,
  type TransactionResponse,
  type TypedDataDomain,
  type TypedDataField
} from 'ethers'
import type { SignerCallContext, WalletSigner } from '../contracts.js'

export interface SignerClientOptions {
  /** Base URL of the signer; `/api/v1` is appended unless it is already there. */
  signerUrl: string
  chainId: number
  /** Keycloak issuer; the token endpoint comes from its OIDC discovery document. */
  issuer: string
  clientId: string
  clientSecret: string
  /** mTLS fetch for the signer (`libs/http/tls-fetch.ts`). */
  signerFetch: typeof fetch
  /** Fetch for Keycloak (plain TLS). */
  oidcFetch?: typeof fetch
  /** How long `sendTransaction` waits for the RPC to know the transaction. */
  txLookupTimeoutMs?: number
}

export class SignerError extends Error {
  constructor(
    message: string,
    readonly status?: number
  ) {
    super(message)
    this.name = 'SignerError'
  }
}

interface SendTransactionResult {
  hash: string
  from: string
  to: string
  nonce: number
  status?: number
  pending: boolean
}

const TOKEN_MARGIN_MS = 30_000

/**
 * State shared by a `SignerClient` and every copy `connect()` makes: the access token, the
 * wallet address and the call context. The secret and the token never leave this object;
 * they are not logged and never appear in an error message.
 */
class SignerTransport {
  private token?: { value: string; expires: number }
  private tokenRequest?: Promise<string>
  private tokenEndpoint?: string
  private address?: Promise<string>
  readonly baseUrl: string
  /**
   * The call context per async flow. A queued job sets it at its start and every signer
   * call made further down that flow carries it; a read tool running concurrently in
   * another flow does not see it, so one user's request is never attributed to another.
   */
  readonly context = new AsyncLocalStorage<SignerCallContext | undefined>()

  constructor(readonly options: SignerClientOptions) {
    const base = options.signerUrl.replace(/\/+$/, '')
    this.baseUrl = base.endsWith('/api/v1') ? base : `${base}/api/v1`
  }

  private async discoverTokenEndpoint(): Promise<string> {
    if (this.tokenEndpoint) return this.tokenEndpoint
    const fetchImpl = this.options.oidcFetch ?? fetch
    const response = await fetchImpl(`${this.options.issuer}/.well-known/openid-configuration`)
    if (!response.ok) throw new SignerError(`OIDC discovery failed: HTTP ${response.status}`)
    const discovery = (await response.json()) as { issuer?: string; token_endpoint?: string }
    if (discovery.issuer !== this.options.issuer) throw new SignerError('OIDC discovery returned another issuer')
    if (!discovery.token_endpoint) throw new SignerError('OIDC discovery has no token_endpoint')
    this.tokenEndpoint = discovery.token_endpoint
    return this.tokenEndpoint
  }

  /** A client-credentials access token, cached until 30 s before it expires. */
  async accessToken(): Promise<string> {
    if (this.token && Date.now() < this.token.expires - TOKEN_MARGIN_MS) return this.token.value
    this.tokenRequest ??= this.requestToken().finally(() => {
      this.tokenRequest = undefined
    })
    return this.tokenRequest
  }

  private async requestToken(): Promise<string> {
    const endpoint = await this.discoverTokenEndpoint()
    const fetchImpl = this.options.oidcFetch ?? fetch
    const response = await fetchImpl(endpoint, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' },
      body: new URLSearchParams({
        grant_type: 'client_credentials',
        client_id: this.options.clientId,
        client_secret: this.options.clientSecret
      })
    })
    if (!response.ok) throw new SignerError(`signer token request failed: HTTP ${response.status}`, response.status)
    const body = (await response.json()) as { access_token?: string; expires_in?: number }
    if (!body.access_token) throw new SignerError('signer token response has no access_token')
    this.token = { value: body.access_token, expires: Date.now() + (body.expires_in ?? 60) * 1000 }
    return this.token.value
  }

  invalidateToken(): void {
    this.token = undefined
  }

  async call<T>(method: 'GET' | 'POST', path: string, body?: unknown): Promise<T> {
    const send = async () => {
      const headers: Record<string, string> = {
        authorization: `Bearer ${await this.accessToken()}`,
        accept: 'application/json'
      }
      if (body !== undefined) headers['content-type'] = 'application/json'
      const context = this.context.getStore()
      if (context) {
        headers['x-request-id'] = context.requestId
        headers['x-on-behalf-of'] = formatOnBehalfOf(context.onBehalfOf)
      }
      // SDK gas estimation and OIDC token refresh can outlast the worker deadline.
      if (path === 'send-transaction') context?.signal?.throwIfAborted()
      return this.options.signerFetch(`${this.baseUrl}/${path}`, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body)
      })
    }

    let response: Response
    try {
      response = await send()
      if (response.status === 401) {
        // The token may have been revoked or rotated early: fetch a new one once.
        this.invalidateToken()
        response = await send()
      }
    } catch (error) {
      if (error instanceof SignerError) throw error
      throw new SignerError(`signer unreachable (${path}): ${(error as Error).message}`)
    }
    if (!response.ok) throw new SignerError(`signer ${path}: ${await errorDetail(response)}`, response.status)
    return (await response.json()) as T
  }

  getAddress(): Promise<string> {
    this.address ??= this.call<{ address?: string }>('GET', 'address')
      .then((body) => {
        if (!body.address) throw new SignerError('signer returned no address')
        return getAddress(body.address)
      })
      .catch((error) => {
        this.address = undefined
        throw error
      })
    return this.address
  }
}

/** `sub=<sub>;username=<url-encoded name>`: ASCII-safe for a header, readable in the log. */
function formatOnBehalfOf(onBehalfOf: SignerCallContext['onBehalfOf']): string {
  return `sub=${encodeURIComponent(onBehalfOf.sub)};username=${encodeURIComponent(onBehalfOf.username)}`
}

/** The signer's error message (its policy refusals are useful), short and on one line. */
async function errorDetail(response: Response): Promise<string> {
  const text = await response.text().catch(() => '')
  let message = text
  try {
    const json = JSON.parse(text) as { message?: unknown; error?: unknown }
    const value = json.message ?? json.error
    message = Array.isArray(value) ? value.join('; ') : typeof value === 'string' ? value : text
  } catch {
    // not JSON
  }
  message = message.replace(/\s+/g, ' ').trim().slice(0, 300)
  return `HTTP ${response.status}${message ? ` ${message}` : ''}`
}

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms))

/**
 * An ethers `Signer` for the organisation wallet whose key lives behind the separate signer
 * service. It cannot sign a transaction offline: `sendTransaction` asks the signer to sign
 * and broadcast it (the signer applies its transaction policy and assigns the nonce), then
 * returns the RPC's view of it. nautilus treats it as a wallet-managed signer.
 */
export class SignerClient extends AbstractSigner implements WalletSigner {
  private readonly transport: SignerTransport

  constructor(options: SignerClientOptions | SignerTransport, provider?: Provider | null) {
    super(provider)
    this.transport = options instanceof SignerTransport ? options : new SignerTransport(options)
  }

  currentCallContext(): SignerCallContext | undefined {
    return this.transport.context.getStore()
  }

  setCallContext(context: SignerCallContext | undefined): void {
    this.transport.context.enterWith(context)
  }

  async health(): Promise<{ ok: boolean; detail: string }> {
    try {
      const body = await this.transport.call<Record<string, unknown>>('GET', 'health')
      const status = typeof body.status === 'string' ? body.status : 'ok'
      return { ok: true, detail: `signer ${status}` }
    } catch (error) {
      return { ok: false, detail: (error as Error).message }
    }
  }

  getAddress(): Promise<string> {
    return this.transport.getAddress()
  }

  connect(provider: Provider | null): SignerClient {
    return new SignerClient(this.transport, provider)
  }

  async signMessage(message: string | Uint8Array): Promise<string> {
    const body = typeof message === 'string' ? { message } : { rawMessage: hexlify(message) }
    const result = await this.transport.call<{ signature?: string }>('POST', 'sign-message', body)
    if (!result.signature) throw new SignerError('signer returned no signature')
    return result.signature
  }

  async signTransaction(_tx: TransactionRequest): Promise<string> {
    throw new SignerError('signTransaction is not supported: the signer service signs and sends in one step')
  }

  async signTypedData(
    _domain: TypedDataDomain,
    _types: Record<string, TypedDataField[]>,
    _value: Record<string, unknown>
  ): Promise<string> {
    throw new SignerError('signTypedData is not supported by the signer service')
  }

  async sendTransaction(tx: TransactionRequest): Promise<TransactionResponse> {
    const provider = this.provider
    if (!provider) throw new SignerError('SignerClient is not connected to a provider')
    if (tx.to == null) throw new SignerError('contract deployment is not supported by the signer service')
    if (tx.chainId != null && Number(tx.chainId) !== this.transport.options.chainId)
      throw new SignerError(`transaction for chain ${tx.chainId}, the signer serves ${this.transport.options.chainId}`)
    if (tx.from != null) {
      const from = await resolveAddress(tx.from, provider)
      if (from.toLowerCase() !== (await this.getAddress()).toLowerCase())
        throw new SignerError('transaction from another address than the wallet')
    }

    const to = await resolveAddress(tx.to, provider)
    const sent = await this.transport.call<SendTransactionResult>('POST', 'send-transaction', {
      chainId: this.transport.options.chainId,
      to,
      data: tx.data ? hexlify(tx.data) : '0x',
      value: tx.value != null ? BigInt(toQuantity(tx.value)).toString() : '0'
    })
    if (!sent.hash) throw new SignerError('signer returned no transaction hash')

    // The signer broadcast it; the RPC may need a moment to see it.
    const deadline = Date.now() + (this.transport.options.txLookupTimeoutMs ?? 30_000)
    for (let delay = 250; ; delay = Math.min(delay * 2, 2_000)) {
      const response = await provider.getTransaction(sent.hash)
      if (response) return response
      if (Date.now() > deadline)
        throw new SignerError(`transaction ${sent.hash} was sent by the signer but the RPC does not know it`)
      await sleep(delay)
    }
  }
}
