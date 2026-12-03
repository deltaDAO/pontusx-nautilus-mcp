import { calculateJwkThumbprint, type JWK } from 'jose'

interface VerificationMethod {
  id: string
  controller: string
  publicKeyJwk?: JWK
}

interface DidDocument {
  id: string
  assertionMethod?: (string | VerificationMethod)[]
  verificationMethod?: VerificationMethod[]
}

async function assertionKeys(issuer: string): Promise<Map<string, JWK>> {
  const keys = new Map<string, JWK>()
  const match = /^did:web:([a-z0-9.-]+)(?:%3a([0-9]{1,5}))?((?::[A-Za-z0-9._-]+)*)$/i.exec(issuer)
  if (!match || match[0] !== issuer) return keys
  const [, host, port, path] = match
  const segments = path.split(':').slice(1)
  if (Number(port) > 65535 || segments.some(segment => segment === '.' || segment === '..')) return keys
  const authority = port ? `${host}:${port}` : host
  const location = segments.length ? segments.join('/') + '/did.json' : '.well-known/did.json'
  const response = await fetch(`https://${authority}/${location}`, { redirect: 'error', signal: AbortSignal.timeout(10_000) })
  if (!response.ok) throw new Error('DDO issuer document is unavailable')
  const document: DidDocument = await response.json()
  if (document.id !== issuer) return keys
  // DID documents may reference their own methods by a relative fragment ("#ddo").
  const absolute = (id: unknown) => typeof id === 'string' && id.startsWith('#') ? issuer + id : id
  for (const assertion of document.assertionMethod ?? []) {
    const method = typeof assertion === 'string'
      ? document.verificationMethod?.find(entry => absolute(entry?.id) === absolute(assertion))
      : assertion
    const id = absolute(method?.id)
    if (typeof id === 'string' && id.startsWith(issuer + '#') && id.length > issuer.length + 1 &&
        !id.includes('#', issuer.length + 1) &&
        method?.controller === issuer && method.publicKeyJwk)
      keys.set(id, method.publicKeyJwk)
  }
  return keys
}

/** WalletApi2VcSigner has already bound the kid to the issuer authorized by the wallet. */
export async function resolveDdoVerificationKey(kid: string): Promise<JWK | undefined> {
  const [issuer, fragment, extra] = kid.split('#')
  if (!fragment || extra !== undefined) return undefined
  return (await assertionKeys(issuer)).get(kid)
}

/** The account names the wallet key, while the JWS will name a verification method. */
export async function assertDdoSigningKey(issuer: string, keyId: string): Promise<void> {
  const keys = await assertionKeys(issuer)
  const relative = keyId.startsWith('#')
  const qualified = keyId.startsWith('did:') || keyId.includes('#')
  const selectedId = relative ? issuer + keyId : qualified ? keyId : issuer + '#' + keyId
  // wallet-api2 returns an internal KMS alias here and the public assertion method in the signed JWS.
  // For these aliases preflight checks key availability; the signer verifies the exact JWS kid and signature.
  const kmsAlias = /^oe\.[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\.kms\.[a-z0-9_-]+$/i.test(keyId)
  for (const [id, jwk] of keys) {
    if (!keyId || (qualified && id !== selectedId)) continue
    if (jwk.kty !== 'RSA' && jwk.kty !== 'EC' && jwk.kty !== 'OKP') continue
    // RFC 7638 also checks that the public parameters for this key type are present.
    const thumbprint = await calculateJwkThumbprint(jwk).catch(() => undefined)
    if (thumbprint && (kmsAlias || id === selectedId || jwk.kid === keyId || thumbprint === keyId)) return
  }
  throw new Error('The wallet signing key is not an assertion method of the DDO issuer')
}
