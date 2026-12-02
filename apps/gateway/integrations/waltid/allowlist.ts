import { CredentialPresentationError } from '@deltadao/nautilus'

/**
 * Where the wallet may send the organisation's credentials. nautilus checks an OpenID4VP
 * request against the verifier host the node announces, but that host comes from the node,
 * and a node that announces none is not checked at all (threat model row 8). So the gateway
 * checks too: every URL the wallet would fetch from or post to must be on
 * `TRUSTED_VERIFIERS`, and the node that opened the session must be on `TRUSTED_NODES`.
 */

type Json = Record<string, unknown>

/** The payload of a compact JWS/JWT, without verifying it. `undefined` if it is not one. */
export function decodeJwtPayload(token: string): Json | undefined {
  const parts = token.trim().split('~')[0].split('.')
  if (parts.length !== 3 || !parts.every((part) => /^[A-Za-z0-9_-]*$/.test(part))) return undefined
  try {
    const payload: unknown = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'))
    return payload && typeof payload === 'object' && !Array.isArray(payload) ? (payload as Json) : undefined
  } catch {
    return undefined
  }
}

/** URL-valued openid4vp parameters: fetched by the wallet, or the target of the VP. */
const URI_PARAMS = ['request_uri', 'response_uri', 'presentation_definition_uri', 'redirect_uri'] as const
/** Parameters the presentation is posted or redirected to. */
const DESTINATION_PARAMS = ['response_uri', 'redirect_uri'] as const

const LOOPBACK = /^(localhost|.*\.localhost|127(?:\.\d{1,3}){3}|::1)$/i

function deny(message: string): never {
  throw new CredentialPresentationError(message, undefined, 'request-invalid')
}

const DEFAULT_PORTS: Record<string, number> = { 'https:': 443, 'http:': 80 }

/** A `TRUSTED_VERIFIERS` entry in comparable form: host name and port, or `*` for any port. */
export interface HostEntry {
  hostname: string
  port: number | '*'
}

/**
 * Parses a `TRUSTED_VERIFIERS` entry: `host`, `host:port`, `host:*`, or a URL
 * (`https://host`, `http://host:8080`). The port is the explicit one, else the scheme's
 * default; an entry without a scheme means https, so `host`, `host:443` and `https://host`
 * all mean the host on port 443 only. `host:*` allows any port. A URL's path is ignored.
 * Host names are compared lower case, IDNA-encoded and without a trailing dot. `undefined`
 * for an entry that is none of these (another scheme, no host); it matches nothing.
 */
export function normaliseHostEntry(entry: string): HostEntry | undefined {
  let value = entry.trim().toLowerCase()
  const anyPort = value.endsWith(':*')
  if (anyPort) value = value.slice(0, -2)
  if (!value.includes('://')) value = `https://${value}`
  let url: URL
  try {
    url = new URL(value)
  } catch {
    return undefined
  }
  const defaultPort = DEFAULT_PORTS[url.protocol]
  if (defaultPort === undefined) return undefined
  const hostname = url.hostname.replace(/\.$/, '')
  if (!hostname) return undefined
  if (anyPort) return url.port ? undefined : { hostname, port: '*' }
  return { hostname, port: url.port ? Number(url.port) : defaultPort }
}

/**
 * Whether `url`'s host and effective port (the explicit port, else the scheme's default)
 * are listed. Only a `host:*` entry matches any port.
 */
export function hostTrusted(url: URL, trusted: readonly string[]): boolean {
  const hostname = url.hostname.toLowerCase().replace(/\.$/, '')
  const port = url.port ? Number(url.port) : DEFAULT_PORTS[url.protocol]
  if (port === undefined) return false
  return trusted
    .map(normaliseHostEntry)
    .some((entry) => !!entry && entry.hostname === hostname && (entry.port === '*' || entry.port === port))
}

/**
 * Whether a host name is listed on any port. Only for an `x509_san_dns` client id, which
 * names a certificate's DNS name, not an endpoint; the URLs the wallet fetches from and
 * posts to are checked with their port.
 */
function hostNameListed(url: URL, trusted: readonly string[]): boolean {
  const hostname = url.hostname.toLowerCase().replace(/\.$/, '')
  return trusted.map(normaliseHostEntry).some((entry) => entry?.hostname === hostname)
}

/**
 * Checks one URL the wallet would fetch from or post to (`https://`, no credentials, host on
 * `TRUSTED_VERIFIERS`). Throws a `request-invalid` `CredentialPresentationError`.
 */
export function checkUrl(label: string, value: string, trusted: readonly string[], allowInsecure: boolean): URL {
  let url: URL
  try {
    url = new URL(value)
  } catch {
    return deny(`The presentation request's ${label} is not a URL.`)
  }
  const loopback = LOOPBACK.test(url.hostname.replace(/^\[|\]$/g, ''))
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && (allowInsecure || loopback)))
    deny(`The presentation request's ${label} must be https://, not ${url.protocol}`)
  if (url.username || url.password) deny(`The presentation request's ${label} carries credentials.`)
  if (!hostTrusted(url, trusted))
    deny(`The presentation request's ${label} host ${url.host} is not a trusted verifier (TRUSTED_VERIFIERS).`)
  return url
}

/** `client_id` is checked when it names a host: a URL, or the `redirect_uri:` / `x509_san_*:` schemes. */
function checkClientId(value: string, trusted: readonly string[], allowInsecure: boolean): void {
  const scheme = /^(redirect_uri|x509_san_uri|x509_san_dns|https?):/i.exec(value)?.[1]?.toLowerCase()
  if (!scheme) return // a DID or a pre-registered id names no host
  if (scheme === 'http' || scheme === 'https') {
    checkUrl('client_id', value, trusted, allowInsecure)
    return
  }
  const rest = value.slice(scheme.length + 1)
  if (scheme === 'x509_san_dns') {
    let host: URL
    try {
      host = new URL(`https://${rest}`)
    } catch {
      return deny('The presentation request\'s client_id names an invalid host.')
    }
    if (host.port || host.pathname !== '/' || host.search || host.hash || host.username)
      deny('The presentation request\'s client_id names an invalid host.')
    if (!hostNameListed(host, trusted))
      deny(`The presentation request's client_id host ${rest} is not a trusted verifier (TRUSTED_VERIFIERS).`)
    return
  }
  checkUrl('client_id', rest, trusted, allowInsecure)
}

export interface TrustedRequest {
  /** Host the presentation goes to (response_uri / redirect_uri), else the request_uri host. */
  verifier: string
}

/**
 * Checks an openid4vp request (as the node's verifier sends it) against `TRUSTED_VERIFIERS`. Throws a `request-invalid` `CredentialPresentationError`.
 *
 * `requireDestination`: the request must name where the presentation goes (it does once
 * the wallet resolved it); before resolving, a `request_uri` alone is enough.
 */
export function assertTrustedRequest(
  request: string,
  trusted: readonly string[],
  options: { allowInsecure: boolean; requireDestination: boolean }
): TrustedRequest {
  if (!trusted.length) deny('No trusted verifiers are configured (TRUSTED_VERIFIERS), so nothing is presented.')

  let url: URL
  try {
    url = new URL(request.trim())
  } catch {
    return deny('The presentation request is not a URL.')
  }
  if (url.protocol !== 'openid4vp:') deny(`The presentation request must be an openid4vp:// URL, not ${url.protocol}`)

  // A repeated parameter is read differently by different parsers (the first value or the
  // last), so the value checked here might not be the one the wallet uses.
  const names = [...url.searchParams.keys()]
  const repeated = names.find((name, index) => names.indexOf(name) !== index)
  if (repeated !== undefined) deny(`The presentation request repeats the parameter ${JSON.stringify(repeated.slice(0, 64))}.`)

  // Parameters from the query, and from an inline request object (`request=<JWT>`).
  const sources: Array<Record<string, unknown>> = [Object.fromEntries(url.searchParams)]
  const requestObject = url.searchParams.get('request')
  if (requestObject) {
    const claims = decodeJwtPayload(requestObject)
    if (!claims) deny('The presentation request carries a request object that cannot be read.')
    sources.push(claims)
  }

  const checked: Record<string, URL> = {}
  for (const source of sources) {
    for (const param of URI_PARAMS) {
      const value = source[param]
      if (value === undefined || value === null || value === '') continue
      if (typeof value !== 'string') deny(`The presentation request's ${param} is not a string.`)
      checked[param] = checkUrl(param, value, trusted, options.allowInsecure)
    }
    const clientId = source.client_id
    if (typeof clientId === 'string' && clientId) checkClientId(clientId, trusted, options.allowInsecure)
  }

  const destination = DESTINATION_PARAMS.map((param) => checked[param]).find(Boolean)
  if (options.requireDestination && !destination)
    deny('The presentation request names no response_uri or redirect_uri, so its destination cannot be checked.')
  const verifier = destination ?? checked.request_uri ?? checked.presentation_definition_uri
  if (!verifier) deny('The presentation request names no verifier URL that could be checked.')
  return { verifier: verifier.host }
}

/** Whether a bare verifier host (`host` or `host:port`, as a node announces it) is trusted. */
export function verifierHostTrusted(host: string, trusted: readonly string[]): boolean {
  const value = host.trim()
  // A host name or IPv4 address with an optional port: nothing a URL could smuggle a path or user into.
  if (!/^[A-Za-z0-9.-]+(:\d{1,5})?$/.test(value)) return false
  try {
    return hostTrusted(new URL(`https://${value}`), trusted)
  } catch {
    return false
  }
}

/** A node URI in comparable form: origin plus path, without trailing slashes. */
export function normaliseNodeUri(uri: string): string | undefined {
  try {
    const url = new URL(uri)
    if (url.protocol !== 'https:' && url.protocol !== 'http:') return undefined
    return `${url.origin}${url.pathname.replace(/\/+$/, '')}`.toLowerCase()
  } catch {
    return undefined
  }
}

/** Whether the node is one of `TRUSTED_NODES`. A libp2p peer id or multiaddr is not. */
export function nodeTrusted(nodeUri: string, trustedNodes: readonly string[]): boolean {
  const node = normaliseNodeUri(nodeUri)
  return !!node && trustedNodes.some((trusted) => normaliseNodeUri(trusted) === node)
}
