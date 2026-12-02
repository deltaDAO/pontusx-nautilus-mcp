import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { CredentialPresentationError } from '@deltadao/nautilus'
import { assertTrustedRequest, checkUrl, hostTrusted, normaliseHostEntry, nodeTrusted, verifierHostTrusted } from './allowlist.js'

const trusted = (entries: string[], url: string) => hostTrusted(new URL(url), entries)

describe('normaliseHostEntry', () => {
  it('gives every entry an effective port: explicit, else the scheme default, https without a scheme', () => {
    for (const entry of ['verifier.example.com', 'verifier.example.com:443', 'https://verifier.example.com', 'https://verifier.example.com:443/'])
      assert.deepEqual(normaliseHostEntry(entry), { hostname: 'verifier.example.com', port: 443 }, entry)
    assert.deepEqual(normaliseHostEntry('http://localhost'), { hostname: 'localhost', port: 80 })
    assert.deepEqual(normaliseHostEntry('http://localhost:7003'), { hostname: 'localhost', port: 7003 })
    assert.deepEqual(normaliseHostEntry('localhost:7003'), { hostname: 'localhost', port: 7003 })
    assert.deepEqual(normaliseHostEntry('verifier.example.com:*'), { hostname: 'verifier.example.com', port: '*' })
    assert.deepEqual(normaliseHostEntry('https://verifier.example.com:*'), { hostname: 'verifier.example.com', port: '*' })
  })

  it('keeps case, trailing-dot and IDN handling', () => {
    assert.deepEqual(normaliseHostEntry(' Verifier.Example.COM. '), { hostname: 'verifier.example.com', port: 443 })
    assert.deepEqual(normaliseHostEntry('verifier.example.com./'), { hostname: 'verifier.example.com', port: 443 })
    assert.deepEqual(normaliseHostEntry('bücher.example:8443'), { hostname: 'xn--bcher-kva.example', port: 8443 })
  })

  it('matches nothing for an entry it cannot read', () => {
    for (const entry of ['', 'ftp://verifier.example.com', 'verifier.example.com:99999', 'verifier.example.com:8443:*'])
      assert.equal(normaliseHostEntry(entry), undefined, entry)
  })
})

describe('hostTrusted', () => {
  it('requires the effective port to match', () => {
    for (const entry of ['verifier.example.com', 'verifier.example.com:443', 'https://verifier.example.com'])
      assert.equal(trusted([entry], 'https://verifier.example.com/x'), true, entry)
    for (const entry of ['verifier.example.com', 'verifier.example.com:443', 'https://verifier.example.com:443'])
      assert.equal(trusted([entry], 'https://verifier.example.com:8443/x'), false, entry)
    assert.equal(trusted(['verifier.example.com:8443'], 'https://verifier.example.com:8443/x'), true)
    assert.equal(trusted(['verifier.example.com:8443'], 'https://verifier.example.com/x'), false)
  })

  it('matches any port only for host:*', () => {
    assert.equal(trusted(['verifier.example.com:*'], 'https://verifier.example.com:8443/x'), true)
    assert.equal(trusted(['verifier.example.com:*'], 'https://verifier.example.com/x'), true)
    assert.equal(trusted(['verifier.example.com:*'], 'https://other.example.com/x'), false)
  })

  it('works for http development setups with explicit ports', () => {
    assert.equal(trusted(['localhost:7003'], 'http://localhost:7003/openid4vc/verify'), true)
    assert.equal(trusted(['http://localhost:7003'], 'http://localhost:7003/openid4vc/verify'), true)
    assert.equal(trusted(['http://localhost'], 'http://localhost/verify'), true)
    assert.equal(trusted(['localhost'], 'http://localhost/verify'), false, 'no scheme means 443')
  })

  it('compares host names case-insensitively and without a trailing dot', () => {
    assert.equal(trusted(['verifier.example.com'], 'https://VERIFIER.example.com./x'), true)
    assert.equal(trusted(['verifier.example.com'], 'https://verifier.example.com.evil.example/x'), false)
  })
})

describe('verifierHostTrusted', () => {
  it('reads an announced host without port as port 443', () => {
    assert.equal(verifierHostTrusted('verifier.example.com', ['verifier.example.com']), true)
    assert.equal(verifierHostTrusted('verifier.example.com:443', ['verifier.example.com']), true)
    assert.equal(verifierHostTrusted('verifier.example.com:8443', ['verifier.example.com']), false)
    assert.equal(verifierHostTrusted('verifier.example.com:8443', ['verifier.example.com:8443']), true)
    assert.equal(verifierHostTrusted('verifier.example.com', ['verifier.example.com:8443']), false)
  })
})

describe('checkUrl', () => {
  it('refuses another port on a trusted host', () => {
    assert.throws(() => checkUrl('response_uri', 'https://verifier.example.com:8443/v', ['verifier.example.com'], false), /not a trusted verifier/)
    assert.equal(checkUrl('response_uri', 'https://verifier.example.com/v', ['https://verifier.example.com:443'], false).host, 'verifier.example.com')
  })
})

describe('assertTrustedRequest', () => {
  const options = { allowInsecure: false, requireDestination: false }
  const list = ['verifier.example.com']
  const requestUri = encodeURIComponent('https://verifier.example.com/openid4vc/request/abc')

  it('accepts a request whose URLs and client id are trusted', () => {
    const request = `openid4vp://?client_id=${encodeURIComponent('x509_san_dns:verifier.example.com')}&request_uri=${requestUri}`
    assert.deepEqual(assertTrustedRequest(request, list, options), { verifier: 'verifier.example.com' })
  })

  it('checks an x509_san_dns client id by host name, and the URLs with their port', () => {
    const uri = encodeURIComponent('https://verifier.example.com:8443/openid4vc/request/abc')
    const request = `openid4vp://?client_id=${encodeURIComponent('x509_san_dns:verifier.example.com')}&request_uri=${uri}`
    assert.deepEqual(assertTrustedRequest(request, ['verifier.example.com:8443'], options), { verifier: 'verifier.example.com:8443' })
    assert.throws(() => assertTrustedRequest(request, list, options), /request_uri host .* not a trusted verifier/)
  })

  it('refuses a request that repeats a parameter', () => {
    const evil = encodeURIComponent('https://evil.example.com/openid4vc/request/abc')
    for (const request of [
      `openid4vp://?request_uri=${evil}&request_uri=${requestUri}`,
      `openid4vp://?request_uri=${requestUri}&request_uri=${requestUri}`,
      `openid4vp://?client_id=a&request_uri=${requestUri}&client_id=b`
    ])
      assert.throws(
        () => assertTrustedRequest(request, list, options),
        (error: unknown) => error instanceof CredentialPresentationError && error.reason === 'request-invalid' && /repeats the parameter/.test(error.message),
        request
      )
  })
})

describe('nodeTrusted', () => {
  it('compares full node URLs, unchanged by the verifier port rules', () => {
    assert.equal(nodeTrusted('https://node.example.com/', ['https://node.example.com']), true)
    assert.equal(nodeTrusted('https://node.example.com:443', ['https://node.example.com']), true)
    assert.equal(nodeTrusted('https://node.example.com:8443', ['https://node.example.com']), false)
  })
})
