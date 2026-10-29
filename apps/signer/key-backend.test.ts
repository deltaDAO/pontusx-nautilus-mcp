import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { hexlify, keccak256, randomBytes, recoverAddress, SigningKey, toUtf8Bytes, Wallet } from 'ethers'
import type { OpenBaoClient } from '../../libs/openbao/index.js'
import { OpenBaoKeyBackend } from './key-backend.js'

/**
 * The secp256k1 plugin's `sign` signs the 32-byte digest as given (go-ethereum
 * `crypto.Sign`) and returns `0x` + r||s||v with v = 0/1.
 */
function fakeBao(wallet: { privateKey: string }, encode: (r: string, s: string, yParity: number) => string) {
  const requests: Array<{ method: string; path: string; body: unknown }> = []
  const client = {
    async request(method: string, path: string, body: { digest: string }) {
      requests.push({ method, path, body })
      const sig = new SigningKey(wallet.privateKey).sign(body.digest)
      return { data: { signature: encode(sig.r, sig.s, sig.yParity) } }
    }
  }
  return { client: client as unknown as OpenBaoClient, requests }
}

const digest = keccak256(toUtf8Bytes('hello'))

describe('OpenBaoKeyBackend', () => {
  it('calls sign on the lower-case key address with the digest', async () => {
    const wallet = Wallet.createRandom()
    const { client, requests } = fakeBao(wallet, (r, s, v) => `${r}${s.slice(2)}0${v}`)
    const backend = new OpenBaoKeyBackend(client, 'secp', wallet.address.toLowerCase())
    assert.equal(backend.address, wallet.address)
    const signature = await backend.signDigest(digest)
    assert.deepEqual(requests, [
      { method: 'POST', path: `secp/keys/${wallet.address.toLowerCase()}/sign`, body: { digest } }
    ])
    assert.equal(recoverAddress(digest, signature), wallet.address)
  })

  it('accepts v as 0/1 and as 27/28', async () => {
    const wallet = Wallet.createRandom()
    for (const encode of [
      (r: string, s: string, v: number) => `${r}${s.slice(2)}0${v}`,
      (r: string, s: string, v: number) => `${r}${s.slice(2)}${(27 + v).toString(16)}`
    ]) {
      const backend = new OpenBaoKeyBackend(fakeBao(wallet, encode).client, 'secp', wallet.address)
      for (let i = 0; i < 8; i++) {
        const d = hexlify(randomBytes(32))
        assert.equal(recoverAddress(d, await backend.signDigest(d)), wallet.address)
      }
    }
  })

  it('refuses a signature from another key or a malformed response', async () => {
    const wallet = Wallet.createRandom()
    const other = fakeBao(Wallet.createRandom(), (r, s, v) => `${r}${s.slice(2)}0${v}`)
    await assert.rejects(new OpenBaoKeyBackend(other.client, 'secp', wallet.address).signDigest(digest), /does not recover/)
    const malformed = fakeBao(wallet, (r, s) => `${r}${s.slice(2)}`)
    await assert.rejects(new OpenBaoKeyBackend(malformed.client, 'secp', wallet.address).signDigest(digest), /no valid signature/)
  })
})
