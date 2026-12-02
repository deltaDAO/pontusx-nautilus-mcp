/**
 * Message templates the wallet may sign with EIP-191 (`personal_sign`). Anything else is
 * refused, so the signer cannot be used as a general-purpose signing oracle.
 *
 *   - `ddo-credential`: nautilus's DDO credential signing input `<header>.<payload>` with
 *     header `{ alg: 'ETH-EIP191', typ: 'JWT' }` and the wallet as issuer.
 *   - `ocean-node-auth`: a 32-byte message (ocean.js and nautilus sign
 *     `keccak256(address + nonce + command)` as bytes for ocean-node requests). Its content
 *     cannot be checked, so it is rate-limited by the signer instead.
 *
 * The gateway no longer signs walt.id web3 login challenges: it reaches the organisation's
 * wallet with an access key, so a challenge (a three-part JWS) is refused like anything else.
 */
export type MessageKind = 'ddo-address-proof' | 'ddo-credential' | 'ocean-node-auth'

export type MessageDecision = { allowed: true; kind: MessageKind } | { allowed: false; reason: string }

const B64URL = /^[A-Za-z0-9_-]+$/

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

export function evaluateMessage(input: { message?: string; rawMessage?: string }, wallet: string, chainId?: number): MessageDecision {
  if (input.rawMessage !== undefined) {
    if (/^0x[0-9a-fA-F]{64}$/.test(input.rawMessage)) return { allowed: true, kind: 'ocean-node-auth' }
    return { allowed: false, reason: 'raw messages must be exactly 32 bytes' }
  }

  const message = input.message
  if (typeof message !== 'string' || message.length === 0) return { allowed: false, reason: 'empty message' }
  if (message.startsWith('Pontus-X DDO signing v1\n')) {
    const fields = /^Pontus-X DDO signing v1\nchainId: ([1-9]\d*)\ndid: did:ope:[a-f0-9]{64}\npayloadSha256: [a-f0-9]{64}\nissuedAt: (\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)$/.exec(message)
    if (fields && fields[0] === message && fields[1] === String(chainId)) {
      const issuedAt = fields[2]
      const time = Date.parse(issuedAt)
      if (Number.isFinite(time) && new Date(time).toISOString() === issuedAt.replace('Z', '.000Z') &&
          Math.abs(Date.now() - time) < 300_000)
        return { allowed: true, kind: 'ddo-address-proof' }
    }
    return { allowed: false, reason: 'invalid DDO address proof' }
  }
  const parts = message.split('.')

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
