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

test('resolves encoded ports and dotted path segments while matching the issuer verbatim', async (t) => {
  const issuer = 'did:web:org.example%3A8443:tenant:wallet.v1'
  const kid = issuer + '#ddo'
  const jwk = { kty: 'EC' }
  const doc = { id: issuer, assertionMethod: [{ id: kid, controller: issuer, publicKeyJwk: jwk }] }
  const lookup = t.mock.method(globalThis, 'fetch', async (url: string) => {
    assert.equal(url, 'https://org.example:8443/tenant/wallet.v1/did.json')
    return Response.json(doc)
  })
  assert.deepEqual(await resolveDdoVerificationKey(kid), jwk)
  doc.id = issuer.replace('%3A', '%3a')
  assert.equal(await resolveDdoVerificationKey(kid), undefined)
  for (const invalid of ['did:web:org.example:..:wallet#ddo', 'did:web:org.example%3A99999#wallet']) {
    assert.equal(await resolveDdoVerificationKey(invalid), undefined)
  }
  assert.equal(lookup.mock.callCount(), 2)
})
