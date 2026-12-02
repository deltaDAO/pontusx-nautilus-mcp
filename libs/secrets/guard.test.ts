import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { findSecretInInput, guardOutput, REDACTED, SecretRegistry } from './guard.js'

const CANARY = 'canary-Zq8!value/with+chars'
const TX_HASH = `0x${'3f'.repeat(32)}`
const ADDRESS = '0x1B083D8584dd3e6Ff37d04a6e7e82b5F622f3985'
const JWT = 'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlLXZhbHVl'

const registryWithCanary = () => {
  const registry = new SecretRegistry()
  registry.register(CANARY)
  return registry
}

describe('SecretRegistry / guardOutput', () => {
  it('redacts a registered value anywhere in a nested result', () => {
    const { value, redactions } = guardOutput(
      { job: { steps: [{ log: `got ${CANARY} from store` }], note: CANARY }, n: 1 },
      registryWithCanary()
    )
    assert.equal(redactions, 2)
    assert.deepEqual(value, { job: { steps: [{ log: `got ${REDACTED} from store` }], note: REDACTED }, n: 1 })
  })

  it('redacts registered values inside errors', () => {
    const { value } = guardOutput({ error: new Error(`upload failed with password ${CANARY}`) }, registryWithCanary())
    assert.deepEqual(value, { error: { name: 'Error', message: `upload failed with password ${REDACTED}` } })
  })

  it('redacts the base64 and URL-encoded forms', () => {
    const registry = registryWithCanary()
    const b64 = Buffer.from(CANARY).toString('base64')
    const url = `https://x.example/?q=${encodeURIComponent(CANARY)}`
    assert.ok(!registry.redact(`auth: ${b64}`).text.includes(b64))
    assert.ok(!registry.redact(url).text.includes(encodeURIComponent(CANARY)))
  })

  it('ignores values too short to register and forgets expired ones', () => {
    const registry = new SecretRegistry()
    registry.register('abc')
    assert.equal(registry.redact('abc').count, 0)
    const expiring = new SecretRegistry(-1)
    expiring.register(CANARY)
    assert.equal(expiring.redact(CANARY).count, 0)
  })

  it('redacts credential shapes without registration', () => {
    const registry = new SecretRegistry()
    const cases: Array<[string, string]> = [
      [`token ${JWT} end`, `token ${REDACTED} end`],
      ['Authorization: Bearer abcdefgh12345678', `Authorization: Bearer ${REDACTED}`],
      ['Authorization: Basic dXNlcjpwYXNzd29yZA==', `Authorization: Basic ${REDACTED}`],
      ['fetch https://alice:hunter22@files.example.com/x', `fetch https://${REDACTED}@files.example.com/x`],
      ['https://s3.example.com/b/k?X-Amz-Signature=abc123&x=1', `https://s3.example.com/b/k?X-Amz-Signature=${REDACTED}&x=1`],
      ['https://node.example.com/d?signature=0xdeadbeef', `https://node.example.com/d?signature=${REDACTED}`],
      ['{"password":"pw-123"}', `{"password":"${REDACTED}"}`]
    ]
    for (const [input, expected] of cases) assert.equal(registry.redact(input).text, expected, input)
    const pem = '-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg\n-----END PRIVATE KEY-----'
    assert.equal(registry.redact(`key:\n${pem}\n`).text, `key:\n${REDACTED}\n`)
    const ec = '-----BEGIN EC PRIVATE KEY-----\nMHcCAQEE\n-----END EC PRIVATE KEY-----'
    assert.equal(registry.redact(ec).text, REDACTED)
  })

  it('redacts wallet access keys, access tokens and DPoP authorisations', () => {
    // Built at runtime and low in entropy, so secret scanners do not take them for real ones.
    const key = `pxk_${'a2'.repeat(8)}_${'K'.repeat(49)}`
    const token = `pxt_${'T'.repeat(43)}`
    const { value } = guardOutput(
      { error: `refused ${key}`, header: `Authorization: DPoP ${token}`, upper: key.toUpperCase(), id: 'ak_01J9ZQ4V8M' },
      new SecretRegistry()
    )
    assert.deepEqual(value, {
      error: `refused ${REDACTED}`,
      header: `Authorization: DPoP ${REDACTED}`,
      upper: REDACTED,
      // The key id is not secret and stays readable.
      id: 'ak_01J9ZQ4V8M'
    })
  })

  it('redacts values under credential-named keys', () => {
    const { value, redactions } = guardOutput({ client_secret: 'x', apiKey: 'y', nested: { Authorization: 'z' } }, new SecretRegistry())
    assert.equal(redactions, 3)
    assert.deepEqual(value, { client_secret: REDACTED, apiKey: REDACTED, nested: { Authorization: REDACTED } })
  })

  it('does not touch transaction hashes, addresses, DIDs or prose about tokens', () => {
    const registry = registryWithCanary()
    const result = {
      hash: TX_HASH,
      from: ADDRESS,
      explorer: `https://sepolia.etherscan.io/tx/${TX_HASH}`,
      did: `did:op:${'ab'.repeat(32)}`,
      issuer: 'did:web:data.example.com',
      signatureOfDdo: `0x${'cd'.repeat(65)}`,
      text: `Approved payment token ${ADDRESS} for 10 OCEAN; Token ${ADDRESS} too. Basic authentication is off. The token allowance was raised.`,
      when: '2026-10-29T12:00:00.000Z',
      price: 1.5
    }
    const { value, redactions } = guardOutput(result, registry)
    assert.equal(redactions, 0)
    assert.deepEqual(value, result)
  })

  it('serialises bigints and survives cycles', () => {
    const cyclic: Record<string, unknown> = { amount: 10n ** 18n }
    cyclic.self = cyclic
    const { value } = guardOutput(cyclic, new SecretRegistry())
    assert.deepEqual(value, { amount: '1000000000000000000', self: '[Circular]' })
  })
})

describe('findSecretInInput', () => {
  it('finds a pasted credential and names its path', () => {
    assert.equal(findSecretInInput({ asset: { headers: [`Bearer ${JWT}`] } }), 'asset.headers.0')
    assert.equal(findSecretInInput({ files: [{ url: 'https://u:p4ss@x.example/f' }] }), 'files.0.url')
    assert.equal(findSecretInInput({ auth: { password: 'pw' } }), 'auth.password')
    assert.equal(findSecretInInput(JWT), '(value)')
  })

  it('accepts ordinary tool input', () => {
    assert.equal(
      findSecretInInput({
        title: 'Weather data',
        description: 'Daily readings; the token allowance is set by the publisher. Basic authentication is not needed.',
        secretRef: 'secret://bao/abc_DEF-123',
        price: 1,
        payTo: ADDRESS,
        txHash: TX_HASH,
        tags: ['climate', 'sensors']
      }),
      undefined
    )
  })
})
