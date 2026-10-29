import { computeAddress, getAddress, recoverAddress, Signature, SigningKey } from 'ethers'
import { OpenBaoClient } from '../../libs/openbao/index.js'

/**
 * Where the wallet key lives. The signer computes every digest itself (after the policy
 * check) and asks the backend only to sign that digest.
 */
export interface KeyBackend {
  readonly address: string
  signDigest(digest: string): Promise<Signature>
  describe(): string
}

/** Development only: a key in memory. Refused in production by the config schema. */
export class LocalKeyBackend implements KeyBackend {
  readonly address: string
  private readonly key: SigningKey

  constructor(privateKey: string) {
    this.key = new SigningKey(privateKey.startsWith('0x') ? privateKey : `0x${privateKey}`)
    this.address = computeAddress(this.key.publicKey)
  }

  async signDigest(digest: string): Promise<Signature> {
    return this.key.sign(digest)
  }

  describe() {
    return 'local (development)'
  }
}

/**
 * Our maintained OpenBao plugin `openbao-plugin-secp256k1` (`<mount>/keys/<address>/sign`).
 * The key is generated inside OpenBao and never leaves it. The plugin returns r||s||v with
 * v the recovery id (0/1); the signature is checked by recovering the address before use.
 */
export class OpenBaoKeyBackend implements KeyBackend {
  readonly address: string

  constructor(
    private readonly bao: OpenBaoClient,
    private readonly mount: string,
    address: string
  ) {
    this.address = getAddress(address)
  }

  async signDigest(digest: string): Promise<Signature> {
    const response = await this.bao.request<{ data?: { signature?: string } }>(
      'POST',
      `${this.mount}/keys/${this.address.toLowerCase()}/sign`,
      { digest }
    )
    const raw = response?.data?.signature
    if (!raw || !/^0x[0-9a-fA-F]{130}$/.test(raw)) throw new Error('OpenBao returned no valid signature')

    const r = `0x${raw.slice(2, 66)}`
    const s = `0x${raw.slice(66, 130)}`
    const vByte = Number.parseInt(raw.slice(130, 132), 16)
    const candidates = vByte >= 27 ? [vByte] : [27 + vByte, 27 + (vByte ^ 1)]

    for (const v of candidates) {
      const signature = Signature.from({ r, s, v })
      if (recoverAddress(digest, signature) === this.address) return signature
    }
    throw new Error('OpenBao signature does not recover to the wallet address')
  }

  describe() {
    return `openbao (${this.mount})`
  }
}
