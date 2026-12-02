import assert from 'node:assert/strict'
import { test } from 'node:test'
import { resolveDdoVerificationKey } from './ddo-signing.js'

test('resolves only the exact assertion key of the SSI issuer', async (t) => {
  const issuer = 'did:web:org.example:wallet'
  const kid = issuer + '#ddo'
  const jwk = { kty: 'RSA', e: 'AQAB' }
  const doc = { id: issuer, assertionMethod: [kid], verificationMethod: [{ id: kid, controller: issuer, publicKeyJwk: jwk }] }
  t.mock.method(globalThis, 'fetch', async (url: string) => {
    assert.equal(url, 'https://org.example/wallet/did.json')
    return Response.json(doc)
  })
  assert.deepEqual(await resolveDdoVerificationKey(kid), jwk)
  doc.assertionMethod = []
  assert.equal(await resolveDdoVerificationKey(kid), undefined)
})
