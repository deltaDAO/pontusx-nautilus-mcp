/**
 * Networks the stack knows by default. OP Sepolia is the default network, and paid
 * operations default to devEURAU there (free assets need no payment token).
 *
 * devEURAU was checked on chain: name/symbol `devEURAU`, 6 decimals.
 */
export interface KnownNetwork {
  chainId: number
  name: string
  rpcUrl: string
  /** Default payment token for paid assets (fixed prices, fees, spend caps). */
  paymentToken?: { address: string; symbol: string; decimals: number }
  /**
   * Escrow v1 contracts (`@oceanprotocol/contracts` 2.x) that nodes still quote here, beside
   * the v2 ones of the address book. pontusx-node is on contracts 2.x.
   */
  legacyEscrows?: string[]
}

export const OP_SEPOLIA: KnownNetwork = {
  chainId: 11155420,
  name: 'OP Sepolia',
  rpcUrl: 'https://sepolia.optimism.io',
  paymentToken: { address: '0xD35141583f374d401fee1BFdDc35910E1D33a588', symbol: 'devEURAU', decimals: 6 },
  // Escrow and EnterpriseEscrow of contracts 2.10.0.
  legacyEscrows: ['0x7842Fa3B2d87Ff1cd52C4152382f7C4B3406E5A6', '0xfa48673a7C36A2A768f89AC1ee8C355D5c367B02']
}

/**
 * Escrow and EnterpriseEscrow (v1) per chain id in the `@oceanprotocol/contracts` 2.10.0
 * address book. Contracts 3.2 redeployed them under new addresses on most chains. The signer
 * keeps the old ones as retired escrows (only `withdraw` and revoking `authorize`), so funds
 * and standing authorisations left there can still be recovered. An address the 3.2 book
 * still lists (Oasis Sapphire) is the same v1 contract, still in use.
 */
export const ESCROWS_2_10_0: Record<number, string[]> = {
  1: ['0x10E71722c34B16440D6889287F3Ed77A74f809BE', '0x3dE5029154256aC90E483f7a4068388F90f3e940'],
  10: ['0xA4E108a4fa07C931cFe4bF2c1c6f9C1579d5a819', '0xe8c6Dc39602031A152440311e364818ba25C2Bc1'],
  8453: ['0xfa48673a7C36A2A768f89AC1ee8C355D5c367B02'],
  23294: ['0x86F2BB9F8f18B5a836b342199a3eC89F282E4018'],
  11155111: ['0x98307499910691aaA93A2D753A02ca5d908D3Cf7', '0x4aA261bC595abC6fDEf0255C83e2a9305261753f'],
  11155420: ['0x7842Fa3B2d87Ff1cd52C4152382f7C4B3406E5A6', '0xfa48673a7C36A2A768f89AC1ee8C355D5c367B02']
}

/**
 * The Escrow v1 contract nautilus (2.0.0-beta.6) funds per chain without an escrow pin: the
 * `EnterpriseEscrow` of contracts 2.9.0, else its `Escrow`. The signer keeps these in use.
 */
export const NAUTILUS_V1_ESCROWS: Record<number, string> = {
  1: '0x3dE5029154256aC90E483f7a4068388F90f3e940',
  10: '0xe8c6Dc39602031A152440311e364818ba25C2Bc1',
  8453: '0xfa48673a7C36A2A768f89AC1ee8C355D5c367B02',
  23294: '0x86F2BB9F8f18B5a836b342199a3eC89F282E4018',
  11155111: '0x4aA261bC595abC6fDEf0255C83e2a9305261753f',
  11155420: '0xfa48673a7C36A2A768f89AC1ee8C355D5c367B02'
}

export const DEFAULT_NETWORK = OP_SEPOLIA

export const KNOWN_NETWORKS: Record<number, KnownNetwork> = {
  [OP_SEPOLIA.chainId]: OP_SEPOLIA
}

export function knownNetwork(chainId: number): KnownNetwork | undefined {
  return KNOWN_NETWORKS[chainId]
}
