import assert from 'node:assert/strict'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import type { NestExpressApplication } from '@nestjs/platform-express'
import { verifyMessage } from 'ethers'
import { TokenError } from '../../libs/oidc/index.js'
import { SignerClient } from '../gateway/signer/signer-client.js'
import { createSignerApp } from './app.js'
import { LocalKeyBackend } from './key-backend.js'
import { SigningService } from './signing.service.js'
import { ADDR, calldata, FakeProvider, fakeChain, memoryLogger, randomPrivateKey, testPolicy } from './test-support.js'
import type { TokenVerifier } from './tokens.js'

const CHAIN_ID = 11155111
const CANARY = 'CANARY-body-value-7f3a'

const verifier: TokenVerifier = {
  async verify(token) {
    if (token !== 'good-token') throw new TokenError('invalid token: signature verification failed')
    return { sub: 'svc', username: 'service-account', clientId: 'nautilus-signer-caller', roles: [] }
  }
}

describe('signer HTTP API', () => {
  const policy = testPolicy()
  const provider = new FakeProvider()
  const key = new LocalKeyBackend(randomPrivateKey())
  const { log, lines } = memoryLogger()
  let app: NestExpressApplication
  let base: string

  const call = (method: string, path: string, init: { body?: unknown; raw?: string; headers?: Record<string, string>; token?: string | null } = {}) =>
    fetch(`${base}/api/v1/${path}`, {
      method,
      headers: {
        ...(init.token === null ? {} : { authorization: `Bearer ${init.token ?? 'good-token'}` }),
        ...(init.body !== undefined || init.raw !== undefined ? { 'content-type': 'application/json' } : {}),
        ...init.headers
      },
      body: init.raw ?? (init.body === undefined ? undefined : JSON.stringify(init.body))
    })

  before(async () => {
    const signing = new SigningService(key, provider.asProvider(), CHAIN_ID, policy, fakeChain, log, 1000)
    app = await createSignerApp({ signing, verifier, log, networks: [{ chainId: CHAIN_ID, name: 'sepolia' }] })
    await app.listen(0, '127.0.0.1')
    base = `http://127.0.0.1:${(app.getHttpServer().address() as AddressInfo).port}`
  })

  after(async () => {
    await app.close()
  })

  it('serves health without a token', async () => {
    const response = await call('GET', 'health', { token: null })
    assert.equal(response.status, 200)
    assert.deepEqual(await response.json(), { status: 'ok', service: 'nautilus-signer' })
  })

  it('requires a valid bearer token', async () => {
    const missing = await call('GET', 'address', { token: null })
    assert.equal(missing.status, 401)
    const bad = await call('GET', 'address', { token: 'forged' })
    assert.equal(bad.status, 401)
    const body = (await bad.json()) as Record<string, unknown>
    assert.equal(body.error, 'unauthorized')
    assert.ok(!JSON.stringify(body).includes('forged'))
    assert.ok(lines.every((line) => !line.includes('forged')))
  })

  it('returns the one configured wallet', async () => {
    const response = await call('GET', 'address')
    assert.deepEqual(await response.json(), { walletId: 1, address: key.address })
    const networks = await call('GET', 'available-networks')
    assert.deepEqual(await networks.json(), { networks: [{ chainId: CHAIN_ID, name: 'sepolia' }] })
  })

  it('propagates or generates the request id', async () => {
    const given = await call('GET', 'address', { headers: { 'x-request-id': 'job-42.step-1' } })
    assert.equal(given.headers.get('x-request-id'), 'job-42.step-1')
    const generated = await call('GET', 'address')
    assert.match(generated.headers.get('x-request-id') ?? '', /^[0-9a-f-]{36}$/)
    const hostile = await call('GET', 'address', { headers: { 'x-request-id': 'a b"}{' } })
    assert.match(hostile.headers.get('x-request-id') ?? '', /^[0-9a-f-]{36}$/)
  })

  it('signs an allowed message and refuses others with 403', async () => {
    const rawMessage = `0x${'42'.repeat(32)}`
    const ok = await call('POST', 'sign-message', { body: { rawMessage, walletId: 7 }, headers: { 'x-on-behalf-of': 'alice@example.com' } })
    assert.equal(ok.status, 200)
    const signed = (await ok.json()) as { signature: string; walletId: number; address: string }
    assert.equal(signed.walletId, 1)
    assert.equal(signed.address, key.address)
    assert.equal(verifyMessage(Buffer.from(rawMessage.slice(2), 'hex'), signed.signature), key.address)
    const logged = lines.map((line) => JSON.parse(line)).find((line) => line.msg === 'message signed')
    assert.equal(logged.onBehalfOf, 'alice@example.com')
    assert.equal(logged.clientId, 'nautilus-signer-caller')

    const refused = await call('POST', 'sign-message', { body: { message: `transfer everything ${CANARY}` } })
    assert.equal(refused.status, 403)
    const body = (await refused.json()) as Record<string, unknown>
    assert.equal(body.error, 'policy_rejection')
    assert.equal(typeof body.reason, 'string')
    assert.ok(!JSON.stringify(body).includes(CANARY))
  })

  it('signs the gateway client request and records both caller fields', async () => {
    const issuer = 'https://issuer.example'
    const client = new SignerClient({
      signerUrl: base, chainId: CHAIN_ID, issuer, clientId: 'nautilus-signer-caller', clientSecret: 'fixture',
      signerFetch: fetch,
      oidcFetch: async (url) => Response.json(String(url).endsWith('/token')
        ? { access_token: 'good-token', expires_in: 60 }
        : { issuer, token_endpoint: issuer + '/token' })
    })
    client.setCallContext({ requestId: 'ssi-quote-test', onBehalfOf: { sub: 'user-42', username: 'Renée;Ops@example.com' } })
    const digest = new Uint8Array(32).fill(42)
    assert.equal(verifyMessage(digest, await client.signMessage(digest)), key.address)
    const signed = lines.map((line) => JSON.parse(line)).find((line) => line.requestId === 'ssi-quote-test' && line.msg === 'message signed')
    assert.equal(signed.onBehalfOf, 'sub=user-42;username=Ren%C3%A9e%3BOps%40example.com')
  })

  it('rejects malformed or control-bearing caller fields', async () => {
    for (const header of ['sub=x;username=a;extra=b', 'sub=x;username=a%0Ab', 'sub=x;username=%FF', 'sub=;username=a']) {
      const response = await call('GET', 'address', { headers: { 'x-on-behalf-of': header } })
      assert.equal(response.status, 400)
    }
  })

  it('rejects invalid input with 400 without echoing it', async () => {
    const both = await call('POST', 'sign-message', { body: { message: CANARY, rawMessage: '0x12' } })
    assert.equal(both.status, 400)
    const notHex = await call('POST', 'sign-message', { body: { rawMessage: CANARY } })
    assert.equal(notHex.status, 400)
    const malformed = await call('POST', 'sign-message', { raw: `{"message": "${CANARY}` })
    assert.equal(malformed.status, 400)
    const badTo = await call('POST', 'send-transaction', { body: { chainId: CHAIN_ID, to: CANARY } })
    assert.equal(badTo.status, 400)
    const wrongChain = await call('POST', 'send-transaction', { body: { chainId: 1, to: ADDR.factory, data: '0x12345678' } })
    assert.equal(wrongChain.status, 400)
    const onBehalf = await call('GET', 'address', { headers: { 'x-on-behalf-of': 'alice\tforged=1' } })
    assert.equal(onBehalf.status, 400)
    for (const response of [both, notHex, malformed, badTo])
      assert.ok(!JSON.stringify(await response.json()).includes(CANARY))
    assert.ok(lines.every((line) => !line.includes(CANARY)))
  })

  it('sends an allowed transaction and refuses a disallowed one with 403', async () => {
    provider.pendingCount = 9
    const data = calldata(policy, 'factory', 'createNftWithErc20')
    const sent = await call('POST', 'send-transaction', { body: { chainId: String(CHAIN_ID), to: ADDR.factory.toLowerCase(), data } })
    assert.equal(sent.status, 201)
    const result = (await sent.json()) as Record<string, unknown>
    assert.deepEqual(Object.keys(result).sort(), ['from', 'hash', 'nonce', 'pending', 'status', 'to'])
    assert.equal(result.nonce, 9)
    assert.equal(result.from, key.address)

    const tx = await call('GET', `transaction/${result.hash}?chainId=${CHAIN_ID}`)
    assert.equal(tx.status, 200)
    const view = (await tx.json()) as Record<string, unknown>
    assert.equal(view.hash, result.hash)
    assert.equal(view.chainId, String(CHAIN_ID))
    assert.equal((await call('GET', `transaction/0x${'00'.repeat(32)}?chainId=${CHAIN_ID}`)).status, 404)
    assert.equal((await call('GET', `transaction/0x1234?chainId=${CHAIN_ID}`)).status, 400)

    const refused = await call('POST', 'send-transaction', { body: { chainId: CHAIN_ID, to: ADDR.stranger, data } })
    assert.equal(refused.status, 403)
    assert.match(((await refused.json()) as { reason: string }).reason, /not a recognised Ocean contract/)

    const nonce = await call('GET', `nonce?chainId=${CHAIN_ID}`)
    assert.deepEqual(await nonce.json(), { nonce: 10 })
    assert.equal((await call('GET', 'nonce')).status, 400)

    const spend = (await (await call('GET', 'spend')).json()) as { transactions: number; limits: { transactionsPerDay: number } }
    assert.equal(spend.transactions, 1)
    assert.equal(spend.limits.transactionsPerDay, 50)
  })
})
