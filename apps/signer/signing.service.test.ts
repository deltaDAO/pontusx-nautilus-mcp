import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { getBytes, hashMessage, Signature, verifyMessage } from 'ethers'
import { evaluateMessage } from '../../libs/tx-policy/index.js'
import { LocalKeyBackend } from './key-backend.js'
import { type CallContext, PolicyRejection, RAW_MESSAGES_PER_MINUTE, RateLimited, SigningService } from './signing.service.js'
import { ADDR, calldata, FakeProvider, fakeChain, memoryLogger, randomPrivateKey, testPolicy } from './test-support.js'

const CHAIN_ID = 11155111
const ctx: CallContext = { requestId: 'req-1', clientId: 'nautilus-signer-caller', onBehalfOf: 'alice' }

function setup(policy = testPolicy()) {
  const provider = new FakeProvider()
  const key = new LocalKeyBackend(randomPrivateKey())
  let signed = 0
  const counting = {
    address: key.address,
    describe: () => key.describe(),
    signDigest: (digest: string) => {
      signed++
      return key.signDigest(digest)
    }
  }
  const { log, lines } = memoryLogger()
  const service = new SigningService(counting, provider.asProvider(), CHAIN_ID, policy, fakeChain, log, 1000)
  return { provider, service, key, lines, signedCount: () => signed, policy }
}

const publish = (policy = testPolicy()) => ({
  chainId: CHAIN_ID,
  to: ADDR.factory,
  data: calldata(policy, 'factory', 'createNftWithErc20')
})

describe('SigningService.sendTransaction', () => {
  it('signs and broadcasts an allowed transaction', async () => {
    const { provider, service, key } = setup()
    provider.pendingCount = 5
    const result = await service.sendTransaction(publish(), ctx)
    assert.equal(provider.broadcast.length, 1)
    const tx = provider.broadcast[0]
    assert.equal(tx.from, key.address)
    assert.equal(tx.to, ADDR.factory)
    assert.equal(tx.chainId, BigInt(CHAIN_ID))
    assert.equal(tx.nonce, 5)
    assert.equal(tx.gasLimit, 120_000n)
    assert.equal(tx.type, 2)
    assert.deepEqual(result, { hash: tx.hash, from: key.address, to: ADDR.factory, nonce: 5, status: 1, pending: false })
    const spend = service.spendToday()
    assert.equal(spend.transactions, 1)
    assert.equal(spend.gasCost, (120_000n * 2_000_000_000n).toString())
  })

  it('never signs or broadcasts a denied transaction', async () => {
    const { provider, service, signedCount, policy, lines } = setup()
    const denied = [
      { chainId: CHAIN_ID, to: ADDR.stranger, data: calldata(policy, 'factory', 'createNftWithErc20') },
      { chainId: CHAIN_ID, to: ADDR.nft, data: calldata(policy, 'nft', 'transferFrom', [ADDR.nft, ADDR.stranger, 1n]) },
      { chainId: CHAIN_ID, to: ADDR.ocean, data: calldata(policy, 'paymentToken', 'approve', [ADDR.stranger, 1n]) },
      { chainId: CHAIN_ID, to: ADDR.factory, data: '0x' },
      { chainId: CHAIN_ID, to: ADDR.factory, data: calldata(policy, 'factory', 'createNftWithErc20'), value: '1000' },
      { chainId: 1, to: ADDR.factory, data: calldata(policy, 'factory', 'createNftWithErc20') }
    ]
    for (const request of denied) await assert.rejects(service.sendTransaction(request, ctx), PolicyRejection)
    assert.equal(signedCount(), 0)
    assert.equal(provider.broadcast.length, 0)
    assert.ok(!provider.calls.includes('broadcastTransaction'))
    // A call the policy refuses outright is not even simulated.
    assert.ok(!provider.calls.includes('estimateGas'))
    assert.equal(service.spendToday().transactions, 0)
    // Refusals are logged with the caller and the human, without calldata.
    const refused = lines.map((line) => JSON.parse(line)).filter((line) => line.msg === 'transaction refused')
    assert.equal(refused.length, 5)
    assert.equal(refused[0].onBehalfOf, 'alice')
    assert.ok(lines.every((line) => !line.includes('00000000000000000000000000000000')))
  })

  it('refuses when the estimated gas would exceed the daily budget', async () => {
    const policy = testPolicy({ maxGasCostPerDay: '1000' })
    const { provider, service, signedCount } = setup(policy)
    await assert.rejects(service.sendTransaction(publish(policy), ctx), /gas budget/)
    assert.equal(signedCount(), 0)
    assert.equal(provider.broadcast.length, 0)
  })

  it('assigns sequential nonces to concurrent calls', async () => {
    const { provider, service } = setup()
    provider.pendingCount = 3 // the RPC lags: it keeps reporting 3 while transactions are in flight
    provider.broadcastDelayMs = 5
    const results = await Promise.all(Array.from({ length: 5 }, () => service.sendTransaction(publish(), ctx)))
    assert.deepEqual(
      results.map((r) => r.nonce),
      [3, 4, 5, 6, 7]
    )
    assert.deepEqual(
      provider.broadcast.map((tx) => tx.nonce),
      [3, 4, 5, 6, 7]
    )
    assert.equal(await service.getNonce(), 8)
    // One at a time: each broadcast happens before the next transaction is estimated.
    const order = provider.calls.filter((c) => c === 'estimateGas' || c === 'broadcastTransaction')
    assert.deepEqual(order, Array.from({ length: 5 }, () => ['estimateGas', 'broadcastTransaction']).flat())
  })

  it('keeps the queue going after a denial and re-reads the nonce after a failed broadcast', async () => {
    const { provider, service } = setup()
    provider.pendingCount = 1
    const [denied, first] = await Promise.allSettled([
      service.sendTransaction({ ...publish(), to: ADDR.stranger }, ctx),
      service.sendTransaction(publish(), ctx)
    ])
    assert.equal(denied.status, 'rejected')
    assert.equal(first.status === 'fulfilled' && first.value.nonce, 1)

    provider.failBroadcast = true
    await assert.rejects(service.sendTransaction(publish(), ctx), /nonce too low/)
    provider.failBroadcast = false
    provider.pendingCount = 2
    assert.equal((await service.sendTransaction(publish(), ctx)).nonce, 2)
    assert.equal(service.spendToday().transactions, 2)
  })

  it('reports a transaction without receipt as pending', async () => {
    const { provider, service } = setup()
    provider.receipt = null
    const result = await service.sendTransaction(publish(), ctx)
    assert.equal(result.pending, true)
    assert.equal(result.status, undefined)
  })

  it('uses a legacy transaction when the RPC has no EIP-1559 fees', async () => {
    const { provider, service } = setup()
    provider.fees = { gasPrice: 7n, maxFeePerGas: null, maxPriorityFeePerGas: null } as never
    await service.sendTransaction(publish(), ctx)
    assert.equal(provider.broadcast[0].type, 0)
    assert.equal(provider.broadcast[0].gasPrice, 7n)
  })
})

describe('SigningService.signMessage', () => {
  const b64 = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')

  it('signs a nautilus DDO credential that recovers to the wallet', async () => {
    const { service, key } = setup()
    const did = `did:ope:${'cd'.repeat(32)}`
    const claims = { id: did, sub: did, jti: did, type: ['VerifiableCredential'], issuer: key.address, iss: key.address, credentialSubject: {} }
    const message = `${b64({ alg: 'ETH-EIP191', typ: 'JWT' })}.${b64(claims)}`
    const signature = await service.signMessage({ message }, ctx)
    assert.equal(verifyMessage(message, signature), key.address)
  })

  it('refuses a walt.id web3 login challenge without signing', async () => {
    const { service, signedCount } = setup()
    const message = `${b64({ alg: 'ES256K' })}.${b64({ nonce: `0x${'11'.repeat(32)}`, exp: Math.floor(Date.now() / 1000) + 300 })}.c2ln`
    await assert.rejects(service.signMessage({ message }, ctx), PolicyRejection)
    assert.equal(signedCount(), 0)
  })

  it('signs 32 raw bytes as EIP-191 over the bytes', async () => {
    const { service, key } = setup()
    const rawMessage = `0x${'42'.repeat(32)}`
    const signature = await service.signMessage({ rawMessage }, ctx)
    assert.equal(verifyMessage(getBytes(rawMessage), signature), key.address)
    assert.equal(Signature.from(signature).serialized, signature)
    assert.notEqual(hashMessage(getBytes(rawMessage)), hashMessage(rawMessage))
  })

  it('refuses messages outside the templates without signing', async () => {
    const { service, signedCount } = setup()
    await assert.rejects(service.signMessage({ message: 'please sign this' }, ctx), PolicyRejection)
    await assert.rejects(service.signMessage({ rawMessage: `0x${'42'.repeat(33)}` }, ctx), PolicyRejection)
    assert.equal(signedCount(), 0)
  })

  it('rate-limits raw message signatures', async () => {
    const { service, signedCount } = setup()
    const rawMessage = `0x${'42'.repeat(32)}`
    assert.equal(evaluateMessage({ rawMessage }, ADDR.factory).allowed, true)
    for (let i = 0; i < RAW_MESSAGES_PER_MINUTE; i++) await service.signMessage({ rawMessage }, ctx)
    await assert.rejects(service.signMessage({ rawMessage }, ctx), RateLimited)
    assert.equal(signedCount(), RAW_MESSAGES_PER_MINUTE)
  })
})
