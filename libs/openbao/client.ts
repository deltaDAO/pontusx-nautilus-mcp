import { readFile } from 'node:fs/promises'

const SERVICE_ACCOUNT_TOKEN = '/var/run/secrets/kubernetes.io/serviceaccount/token'

export interface OpenBaoOptions {
  addr: string
  auth: 'kubernetes' | 'token'
  /** Kubernetes auth role. */
  role?: string
  /** Static token (development, or an orchestrator-injected short-lived token). */
  token?: string
  /** Mount of the kubernetes auth method. */
  kubernetesMount?: string
  fetchImpl?: typeof fetch
}

export class OpenBaoError extends Error {
  constructor(
    message: string,
    readonly status?: number
  ) {
    super(message)
    this.name = 'OpenBaoError'
  }
}

/**
 * A minimal OpenBao HTTP client. It authenticates with the Kubernetes auth method (the
 * pod's ServiceAccount token, so no static secret exists) and logs in again when the
 * token expires. Error messages never include request bodies.
 */
export class OpenBaoClient {
  private token?: string
  private tokenExpires = 0
  private login?: Promise<string>
  private readonly fetchImpl: typeof fetch

  constructor(private readonly options: OpenBaoOptions) {
    this.fetchImpl = options.fetchImpl ?? fetch
    if (options.auth === 'token') {
      if (!options.token) throw new OpenBaoError('BAO_TOKEN is required for token auth')
      this.token = options.token
      this.tokenExpires = Number.POSITIVE_INFINITY
    }
  }

  private async currentToken(): Promise<string> {
    if (this.token && Date.now() < this.tokenExpires - 30_000) return this.token
    this.login ??= this.kubernetesLogin().finally(() => {
      this.login = undefined
    })
    return this.login
  }

  private async kubernetesLogin(): Promise<string> {
    const jwt = (await readFile(SERVICE_ACCOUNT_TOKEN, 'utf8')).trim()
    const mount = this.options.kubernetesMount ?? 'kubernetes'
    const response = await this.fetchImpl(`${this.options.addr}/v1/auth/${mount}/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ role: this.options.role, jwt }),
      // A redirect would carry the login JWT (and later the token) to another host.
      redirect: 'error'
    })
    if (!response.ok) throw new OpenBaoError(`kubernetes login failed: HTTP ${response.status}`, response.status)
    const body = (await response.json()) as { auth?: { client_token?: string; lease_duration?: number } }
    if (!body.auth?.client_token) throw new OpenBaoError('kubernetes login returned no token')
    this.token = body.auth.client_token
    this.tokenExpires = Date.now() + (body.auth.lease_duration ?? 300) * 1000
    return this.token
  }

  async request<T>(method: 'GET' | 'POST' | 'PUT' | 'DELETE' | 'LIST', path: string, body?: unknown): Promise<T | undefined> {
    const send = async (token: string) =>
      this.fetchImpl(`${this.options.addr}/v1/${path.replace(/^\/+/, '')}`, {
        method,
        headers: { 'x-vault-token': token, 'content-type': 'application/json' },
        body: body === undefined ? undefined : JSON.stringify(body),
        // fetch keeps custom headers across redirects: never follow one with the token.
        redirect: 'error'
      })

    let response = await send(await this.currentToken())
    if (response.status === 403 && this.options.auth === 'kubernetes') {
      this.tokenExpires = 0
      response = await send(await this.currentToken())
    }
    if (response.status === 404) return undefined
    if (!response.ok) {
      const detail = await response
        .json()
        .then((json: { errors?: string[] }) => json.errors?.join('; ') ?? '')
        .catch(() => '')
      throw new OpenBaoError(`${method} ${path}: HTTP ${response.status} ${detail}`.trim(), response.status)
    }
    if (response.status === 204) return undefined
    return (await response.json()) as T
  }

  // KV v2 ------------------------------------------------------------------------------

  async kvGet(mount: string, path: string): Promise<Record<string, unknown> | undefined> {
    const result = await this.request<{ data?: { data?: Record<string, unknown> } }>('GET', `${mount}/data/${path}`)
    return result?.data?.data
  }

  async kvPut(mount: string, path: string, data: Record<string, unknown>): Promise<void> {
    await this.request('POST', `${mount}/data/${path}`, { data })
  }

  /** Write-once: fails if the path already exists (check-and-set 0). */
  async kvCreate(mount: string, path: string, data: Record<string, unknown>): Promise<void> {
    await this.request('POST', `${mount}/data/${path}`, { options: { cas: 0 }, data })
  }

  async kvList(mount: string, path: string): Promise<string[]> {
    const result = await this.request<{ data?: { keys?: string[] } }>('LIST', `${mount}/metadata/${path}`)
    return result?.data?.keys ?? []
  }

  /** Deletes every version and the metadata: the value cannot be recovered. */
  async kvDestroy(mount: string, path: string): Promise<void> {
    await this.request('DELETE', `${mount}/metadata/${path}`)
  }

  async health(): Promise<{ initialized: boolean; sealed: boolean; version?: string }> {
    const response = await this.fetchImpl(`${this.options.addr}/v1/sys/health?standbyok=true&sealedcode=200&uninitcode=200`, {
      redirect: 'error'
    })
    return (await response.json()) as { initialized: boolean; sealed: boolean; version?: string }
  }
}
