/**
 * The output guard: the last line of defence for the rule that an agent never reads a
 * secret. Every tool result, error, stored job result and audit row passes through it.
 *
 * It redacts two kinds of things:
 *   - exact values this process resolved or created (secret values, share passwords,
 *     tokens), registered with `SecretRegistry.register`;
 *   - things that look like credentials whatever their origin: JWT/JWS, wallet access keys
 *     and tokens (`pxk_`, `pxt_`), `Bearer`/`DPoP`/`Basic` values, credentials in URLs,
 *     signature and token query parameters, PEM private keys.
 *
 * Shapes are deliberately broad: a false positive costs a redacted string in a tool
 * result, a false negative leaks a secret to a model.
 */

export const REDACTED = '[REDACTED]'

const PATTERNS: Array<[RegExp, string | ((...m: string[]) => string)]> = [
  // PEM private keys
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, REDACTED],
  // JWT / JWS / JWE compact serialisations (base64url segments starting with a JSON header)
  [/\beyJ[A-Za-z0-9_-]{4,}(?:\.[A-Za-z0-9_-]*){2,4}/g, REDACTED],
  // Wallet access keys and access tokens (wallet UI access keys), in any letter case
  [/\bpx[kt]_[A-Za-z0-9_-]{8,}/gi, REDACTED],
  // Authorization header values. `Bearer` and `DPoP` in any case. `Basic` and `Token` only as
  // capitalised schemes with a credential-shaped value (12+ characters with a digit or
  // symbol, not a 0x address or hash): prose such as "payment token 0x1B08…" or "Basic
  // authentication" must survive, or tool results and asset descriptions break.
  [/\b(Bearer|DPoP)\s+[A-Za-z0-9._~+/=-]{8,}/gi, (_m, scheme) => `${scheme} ${REDACTED}`],
  [
    /\b(Basic|Token)\s+(?!0x[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?\b)(?=[A-Za-z]*[0-9._~+/=-])[A-Za-z0-9._~+/=-]{12,}/g,
    (_m, scheme) => `${scheme} ${REDACTED}`
  ],
  // user:password@ in URLs
  [/\b([a-z][a-z0-9+.-]*:\/\/)[^/\s:@'"]+:[^/\s@'"]+@/gi, (_m, scheme) => `${scheme}${REDACTED}@`],
  // credential-bearing query parameters (signed download URLs, presigned S3 URLs, ...)
  [
    /([?&](?:signature|sig|token|access_token|id_token|password|pass|apikey|api_key|x-amz-signature|x-amz-credential|x-amz-security-token|nonce)=)[^&\s"'#]+/gi,
    (_m, prefix) => `${prefix}${REDACTED}`
  ],
  // "password": "...", "secret": "...", "authorization": "..." in serialised JSON or text
  [
    /("?(?:password|passwd|secret|client_secret|secretAccessKey|privateKey|private_key|authorization|apiKey|api_key|token|accessToken|refreshToken)"?\s*[:=]\s*)"[^"]*"/gi,
    (_m, key) => `${key}"${REDACTED}"`
  ]
]

const MIN_REGISTERED_LENGTH = 6
const DEFAULT_TTL_MS = 24 * 60 * 60 * 1000

/**
 * Values this process must never return. Kept in memory only, for `ttlMs` after the last
 * registration, so a value the gateway handled once cannot slip into a later result.
 */
export class SecretRegistry {
  private readonly values = new Map<string, number>()

  constructor(private readonly ttlMs = DEFAULT_TTL_MS) {}

  register(value: string | undefined | null): void {
    if (!value || value.length < MIN_REGISTERED_LENGTH) return
    this.values.set(value, Date.now() + this.ttlMs)
    // Common encodings of the same value.
    this.values.set(encodeURIComponent(value), Date.now() + this.ttlMs)
    this.values.set(Buffer.from(value).toString('base64'), Date.now() + this.ttlMs)
  }

  /** Registered values, longest first, so a value containing another is replaced whole. */
  private live(): string[] {
    const now = Date.now()
    for (const [value, expires] of this.values) if (expires < now) this.values.delete(value)
    return [...this.values.keys()].sort((a, b) => b.length - a.length)
  }

  redact(text: string): { text: string; count: number } {
    let count = 0
    let out = text
    for (const value of this.live()) {
      if (!out.includes(value)) continue
      count += out.split(value).length - 1
      out = out.split(value).join(REDACTED)
    }
    for (const [pattern, replacement] of PATTERNS) {
      out = out.replace(pattern, (...match: string[]) => {
        count++
        return typeof replacement === 'string' ? replacement : replacement(...match)
      })
    }
    return { text: out, count }
  }
}

/**
 * Deep-copies `value`, redacting every string. Object keys that name a credential have
 * their value replaced entirely. Returns how many redactions were made, which the caller
 * audits: a non-zero count means some code path tried to return a secret.
 */
export function guardOutput<T>(value: T, registry: SecretRegistry): { value: T; redactions: number } {
  let redactions = 0
  const seen = new WeakSet<object>()

  const walk = (input: unknown, key?: string): unknown => {
    if (typeof input === 'string') {
      if (key && SECRET_KEY.test(key) && input.length > 0) {
        redactions++
        return REDACTED
      }
      const result = registry.redact(input)
      redactions += result.count
      return result.text
    }
    if (typeof input === 'bigint') return input.toString()
    if (input === null || typeof input !== 'object') return input
    if (seen.has(input)) return '[Circular]'
    seen.add(input)
    if (Array.isArray(input)) return input.map((item) => walk(item))
    if (input instanceof Error) return walk({ name: input.name, message: input.message })
    const out: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(input)) out[k] = walk(v, k)
    return out
  }

  return { value: walk(value) as T, redactions }
}

/** Keys whose value is a credential however harmless it looks. */
export const SECRET_KEY =
  /^(password|passwd|secret|client_?secret|secret_?access_?key|private_?key|authorization|api_?key|access_?token|refresh_?token|id_?token|session_?token|bearer|cookie|set-cookie)$/i

/**
 * Rejects tool arguments that carry a secret value. Tools take `{ secretRef }` instead;
 * this catches an agent (or a prompt injection) pasting a token into a free-form field.
 */
export function findSecretInInput(value: unknown, path = ''): string | undefined {
  if (typeof value === 'string') {
    const probe = new SecretRegistry().redact(value)
    return probe.count > 0 ? path || '(value)' : undefined
  }
  if (value === null || typeof value !== 'object') return undefined
  for (const [key, entry] of Object.entries(value)) {
    const at = path ? `${path}.${key}` : key
    if (SECRET_KEY.test(key) && typeof entry === 'string' && entry.length > 0) return at
    const found = findSecretInInput(entry, at)
    if (found) return found
  }
  return undefined
}
