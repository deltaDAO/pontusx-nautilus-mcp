import type { JWK } from 'jose'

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

/** WalletApi2VcSigner has already bound the kid to the issuer authorized by the wallet. */
export async function resolveDdoVerificationKey(kid: string): Promise<JWK | undefined> {
  const match = /^(did:web:([a-z0-9.-]+)((?::[A-Za-z0-9_-]+)*))#([^#]+)$/i.exec(kid)
  if (!match) return undefined
  const [, issuer, host, path] = match
  const location = path ? path.split(':').slice(1).join('/') + '/did.json' : '.well-known/did.json'
  const response = await fetch(`https://${host}/${location}`, { redirect: 'error', signal: AbortSignal.timeout(10_000) })
  if (!response.ok) throw new Error('DDO issuer document is unavailable')
  const document: DidDocument = await response.json()
  if (document.id !== issuer) return undefined
  for (const assertion of document.assertionMethod ?? []) {
    const method = typeof assertion === 'string'
      ? document.verificationMethod?.find(entry => entry.id === assertion)
      : assertion
    if (method?.id === kid && method.controller === issuer) return method.publicKeyJwk
  }
  return undefined
}
