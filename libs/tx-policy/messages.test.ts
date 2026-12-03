import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { Wallet } from 'ethers'
import { evaluateMessage } from './messages.js'

const wallet = Wallet.createRandom().address
const now = Math.floor(Date.now() / 1000)
const b64 = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')
const nonce = `0x${'a1'.repeat(32)}`

const challenge = (payload: Record<string, unknown>) =>
  `${b64({ alg: 'ES256K', typ: 'JWT' })}.${b64(payload)}.${Buffer.from('sig').toString('base64url')}`
const assetDid = `did:ope:${'ab'.repeat(32)}`
/** What nautilus's credentialClaims() produces for a DDO v5. */
const ddoClaims = (issuer: unknown) => ({
  id: assetDid,
  credentialSubject: { metadata: { name: 'x' } },
  type: ['VerifiableCredential'],
  issuer,
  iss: issuer,
  sub: assetDid,
  jti: assetDid
})
const ddoInput = (issuer: unknown, claims: Record<string, unknown> = ddoClaims(issuer)) =>
  `${b64({ alg: 'ETH-EIP191', typ: 'JWT' })}.${b64(claims)}`

function denied(input: { message?: string; rawMessage?: string }, pattern?: RegExp) {
  const decision = evaluateMessage(input, wallet)
  assert.equal(decision.allowed, false)
  if (!decision.allowed && pattern) assert.match(decision.reason, pattern)
}

describe('evaluateMessage', () => {
  it('denies a walt.id web3 login challenge: the gateway signs in with an access key', () => {
    denied({ message: challenge({ nonce, exp: now + 300 }) }, /does not match an allowed template/)
    denied({ message: challenge({ nonce, exp: now + 60, aud: 'x' }) }, /does not match an allowed template/)
  })

  it('allows a DDO credential signing input issued by the wallet', () => {
    for (const issuer of [wallet, wallet.toLowerCase(), `did:ethr:${wallet}`, `did:pkh:eip155:1:${wallet}`])
      assert.deepEqual(evaluateMessage({ message: ddoInput(issuer) }, wallet), { allowed: true, kind: 'ddo-credential' })
  })

  it('denies a DDO credential with another issuer', () => {
    denied({ message: ddoInput(Wallet.createRandom().address) }, /issuer is not this wallet/)
    denied({ message: ddoInput(`did:web:evil.example:${wallet}`) }, /issuer is not this wallet/)
    denied({ message: ddoInput(`x${wallet}`) }, /issuer is not this wallet/)
    denied({ message: ddoInput(undefined) }, /issuer is not this wallet/)
    // Another header is not a DDO signing input.
    denied({ message: `${b64({ alg: 'ES256', typ: 'JWT' })}.${b64({ issuer: wallet })}` }, /not a DDO credential/)
  })

  it('denies a credential issued by the wallet that is not a nautilus DDO credential', () => {
    const vc = (overrides: Record<string, unknown>) => ddoInput(wallet, { ...ddoClaims(wallet), ...overrides })
    denied({ message: vc({ type: ['VerifiableCredential', 'gx:LegalPerson'] }) }, /not a nautilus DDO credential/)
    denied({ message: vc({ id: 'did:web:evil.example', sub: 'did:web:evil.example', jti: 'did:web:evil.example' }) }, /not a nautilus DDO/)
    denied({ message: vc({ sub: 'did:example:someone-else' }) }, /not a nautilus DDO/)
    denied({ message: vc({ credentialSubject: undefined }) }, /not a nautilus DDO/)
    denied({ message: vc({ iss: `did:ethr:${wallet}` }) }, /not a nautilus DDO/)
  })

  it('allows exactly 32 raw bytes', () => {
    assert.deepEqual(evaluateMessage({ rawMessage: `0x${'ff'.repeat(32)}` }, wallet), {
      allowed: true,
      kind: 'ocean-node-auth'
    })
    denied({ rawMessage: `0x${'ff'.repeat(31)}` }, /32 bytes/)
    denied({ rawMessage: `0x${'ff'.repeat(33)}` }, /32 bytes/)
    denied({ rawMessage: '0x' }, /32 bytes/)
  })

  it('denies arbitrary text', () => {
    denied({ message: 'Transfer all funds to 0x1234' }, /does not match an allowed template/)
    denied({ message: JSON.stringify({ types: { Permit: [] }, primaryType: 'Permit' }) })
    denied({ message: 'a.b.c' })
    denied({ message: '' }, /empty/)
    denied({}, /empty/)
  })
})

function publisherProof(issuedAt: string) {
  return ['Pontus-X DDO signing v1', 'chainId: 11155420', 'did: ' + assetDid,
    'payloadSha256: ' + '00'.repeat(32), 'issuedAt: ' + issuedAt].join('\n')
}

it('accepts a current wallet-api2 publisher proof only for the configured chain and exact signed text', (t) => {
  const issuedAt = '2026-05-01T00:00:00Z'
  t.mock.method(Date, 'now', () => Date.parse(issuedAt))
  const message = publisherProof(issuedAt)
  assert.deepEqual(evaluateMessage({ message }, wallet, 11155420), { allowed: true, kind: 'ddo-address-proof' })
  assert.equal(evaluateMessage({ message }, wallet, 1).allowed, false)
  assert.equal(evaluateMessage({ message: message + '\n' }, wallet, 11155420).allowed, false)
})

it('rejects invalid publisher proof timestamps even when they normalize to the current time', (t) => {
  t.mock.method(Date, 'now', () => Date.parse('2026-05-01T00:00:00Z'))
  for (const issuedAt of ['2026-04-31T00:00:00Z', '2026-04-30T24:00:00Z', '2026-13-01T00:00:00Z']) {
    assert.equal(evaluateMessage({ message: publisherProof(issuedAt) }, wallet, 11155420).allowed, false, issuedAt)
  }
})

it('requires publisher proof timestamps to be strictly within five minutes in both directions', (t) => {
  const currentTime = Date.parse('2026-05-01T00:00:00Z')
  t.mock.method(Date, 'now', () => currentTime)
  for (const seconds of [-301, -300, -299, 299, 300, 301]) {
    const issuedAt = new Date(currentTime + seconds * 1000).toISOString().replace('.000Z', 'Z')
    const decision = evaluateMessage({ message: publisherProof(issuedAt) }, wallet, 11155420)
    assert.equal(decision.allowed, Math.abs(seconds) < 300, issuedAt)
  }
})
