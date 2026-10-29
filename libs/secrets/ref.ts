import { randomBytes } from 'node:crypto'

/**
 * An opaque reference to a secret. The agent only ever sees this string; the value lives
 * in OpenBao (`secret://bao/<id>`) or, in development, in the gateway's environment
 * (`secret://env/<NAME>`).
 */
export type SecretRef = string

const REF = /^secret:\/\/(bao|env)\/([A-Za-z0-9_-]{1,128})$/

export function parseSecretRef(ref: string): { backend: 'bao' | 'env'; id: string } {
  const match = REF.exec(ref)
  if (!match) throw new Error('not a secret reference (expected secret://bao/<id> or secret://env/<NAME>)')
  return { backend: match[1] as 'bao' | 'env', id: match[2] }
}

export function newSecretId(): string {
  return randomBytes(18).toString('base64url')
}

/**
 * Whether `url` may receive the secret: its origin (scheme, host, port) must be one the
 * human entered on the secret page. Comparison is on the parsed origin, so
 * `https://files.example.com.evil.net` does not match `https://files.example.com`.
 */
export function originAllowed(url: string, allowedOrigins: readonly string[]): boolean {
  let origin: string
  try {
    origin = new URL(url).origin
  } catch {
    return false
  }
  return allowedOrigins.some((allowed) => {
    try {
      return new URL(allowed).origin === origin
    } catch {
      return false
    }
  })
}
