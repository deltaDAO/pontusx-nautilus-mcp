import assert from 'node:assert/strict'
import { test } from 'node:test'
import { calculateJwkThumbprint } from 'jose'
import { assertDdoSigningKey, resolveDdoVerificationKey } from './ddo-signing.js'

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

test('resolves fragment-relative assertion references and method IDs against the issuer', async (t) => {
  const issuer = 'did:web:org.example:wallet'
  const kid = issuer + '#ddo'
  const jwk = { kty: 'RSA', e: 'AQAB' }
  const doc = { id: issuer, assertionMethod: ['#ddo'], verificationMethod: [{ id: '#ddo', controller: issuer, publicKeyJwk: jwk }] }
  t.mock.method(globalThis, 'fetch', async () => Response.json(doc))
  assert.deepEqual(await resolveDdoVerificationKey(kid), jwk)
  doc.assertionMethod = [kid]
  assert.deepEqual(await resolveDdoVerificationKey(kid), jwk)
  doc.verificationMethod[0].controller = 'did:web:other.example'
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

test('preflight checks the selected wallet key against the issuer’s assertion methods', async (t) => {
  const issuer = 'did:web:org.example'
  const kid = issuer + '#ddo'
  const jwk = { kty: 'RSA', n: 'sXch', e: 'AQAB', kid: 'wallet-key' }
  const doc = { id: issuer, assertionMethod: [kid], verificationMethod: [{ id: kid, controller: issuer, publicKeyJwk: jwk }] }
  t.mock.method(globalThis, 'fetch', async () => Response.json(doc))
  for (const keyId of [kid, 'ddo', '#ddo', jwk.kid, await calculateJwkThumbprint(jwk)]) {
    await assertDdoSigningKey(issuer, keyId)
  }
  await assert.rejects(() => assertDdoSigningKey(issuer, 'another-key'), /not an assertion method/)
  jwk.kid = 'did:web:other.example#ddo'
  await assert.rejects(() => assertDdoSigningKey(issuer, jwk.kid), /not an assertion method/)
  jwk.kid = 'wallet-key'
  const modulus = jwk.n
  jwk.n = ''
  await assert.rejects(() => assertDdoSigningKey(issuer, 'ddo'), /not an assertion method/)
  jwk.n = modulus
  doc.verificationMethod[0].controller = 'did:web:other.example'
  await assert.rejects(() => assertDdoSigningKey(issuer, 'ddo'), /not an assertion method/)
  doc.verificationMethod[0].controller = issuer
  doc.assertionMethod = []
  await assert.rejects(() => assertDdoSigningKey(issuer, jwk.kid), /not an assertion method/)
})
