/**
 * Message templates the wallet may sign with EIP-191 (`personal_sign`). Anything else is
 * refused, so the signer cannot be used as a general-purpose signing oracle.
 *
 *   - `waltid-login`: the walt.id web3 challenge, a JWS whose payload is exactly
 *     `{ nonce: 0x<32 bytes>, exp }` with `exp` at most 10 minutes ahead.
 *   - `ddo-credential`: nautilus's DDO credential signing input `<header>.<payload>` with
 *     header `{ alg: 'ETH-EIP191', typ: 'JWT' }` and the wallet as issuer.
 *   - `ocean-node-auth`: a 32-byte message (ocean.js and nautilus sign
 *     `keccak256(address + nonce + command)` as bytes for ocean-node requests). Its content
 *     cannot be checked, so it is rate-limited by the signer instead.
 */
export type MessageKind = 'waltid-login' | 'ddo-credential' | 'ocean-node-auth'

export type MessageDecision = { allowed: true; kind: MessageKind } | { allowed: false; reason: string }

const B64URL = /^[A-Za-z0-9_-]+$/
const MAX_CHALLENGE_AHEAD_S = 600

function decodeJson(segment: string): Record<string, unknown> | undefined {
  if (!B64URL.test(segment)) return undefined
  try {
    const value = JSON.parse(Buffer.from(segment, 'base64url').toString('utf8'))
    return value && typeof value === 'object' && !Array.isArray(value) ? value : undefined
  } catch {
    return undefined
  }
}

function issuerOf(credential: Record<string, unknown>): string | undefined {
  const issuer = credential.issuer
  if (typeof issuer === 'string') return issuer
  if (issuer && typeof issuer === 'object' && typeof (issuer as { id?: unknown }).id === 'string')
    return (issuer as { id: string }).id
  return undefined
}

/**
 * The exact shape nautilus's `credentialClaims` produces for a DDO v5: type
 * `['VerifiableCredential']`, `id` = `sub` = `jti` = a `did:ope:` asset DID, `iss` =
 * `issuer`, and a `credentialSubject`. Anything else (an arbitrary VC with the wallet as
 * issuer) is refused.
 */
function isDdoCredential(payload: Record<string, unknown>): boolean {
  const id = payload.id
  return (
    Array.isArray(payload.type) &&
    payload.type.length === 1 &&
    payload.type[0] === 'VerifiableCredential' &&
    typeof id === 'string' &&
    /^did:ope:[0-9a-f]{64}$/.test(id) &&
    payload.sub === id &&
    payload.jti === id &&
    payload.iss === payload.issuer &&
    typeof payload.credentialSubject === 'object' &&
    payload.credentialSubject !== null
  )
}

export function evaluateMessage(
  input: { message?: string; rawMessage?: string },
  wallet: string,
  nowSeconds = Math.floor(Date.now() / 1000)
): MessageDecision {
  if (input.rawMessage !== undefined) {
    if (/^0x[0-9a-fA-F]{64}$/.test(input.rawMessage)) return { allowed: true, kind: 'ocean-node-auth' }
    return { allowed: false, reason: 'raw messages must be exactly 32 bytes' }
  }

  const message = input.message
  if (typeof message !== 'string' || message.length === 0) return { allowed: false, reason: 'empty message' }
  const parts = message.split('.')

  if (parts.length === 3) {
    const header = decodeJson(parts[0])
    const payload = decodeJson(parts[1])
    if (header && payload && B64URL.test(parts[2])) {
      const keys = Object.keys(payload).sort().join(',')
      const exp = payload.exp
      if (
        keys === 'exp,nonce' &&
        typeof payload.nonce === 'string' &&
        /^0x[0-9a-f]{64}$/i.test(payload.nonce) &&
        typeof exp === 'number' &&
        exp > nowSeconds &&
        exp <= nowSeconds + MAX_CHALLENGE_AHEAD_S
      )
        return { allowed: true, kind: 'waltid-login' }
    }
    return { allowed: false, reason: 'not a walt.id login challenge' }
  }

  if (parts.length === 2) {
    const header = decodeJson(parts[0])
    const payload = decodeJson(parts[1])
    if (header?.alg === 'ETH-EIP191' && header.typ === 'JWT' && payload) {
      // nautilus's Eip191VcSigner writes the bare address; an ethr/pkh DID of the wallet is
      // accepted too. A suffix match alone would also accept `did:web:evil.example:0x<wallet>`.
      const issuer = issuerOf(payload)?.toLowerCase() ?? ''
      const address = wallet.toLowerCase()
      const ownDid = /^did:(ethr|pkh):([a-z0-9:-]+:)?0x[0-9a-f]{40}$/.test(issuer) && issuer.endsWith(`:${address}`)
      if (issuer !== address && !ownDid) return { allowed: false, reason: 'DDO credential issuer is not this wallet' }
      if (!isDdoCredential(payload)) return { allowed: false, reason: 'payload is not a nautilus DDO credential' }
      return { allowed: true, kind: 'ddo-credential' }
    }
    return { allowed: false, reason: 'not a DDO credential signing input' }
  }

  return { allowed: false, reason: 'message does not match an allowed template' }
}
