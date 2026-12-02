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

export const DEFAULT_NETWORK = OP_SEPOLIA

export const KNOWN_NETWORKS: Record<number, KnownNetwork> = {
  [OP_SEPOLIA.chainId]: OP_SEPOLIA
}

export function knownNetwork(chainId: number): KnownNetwork | undefined {
  return KNOWN_NETWORKS[chainId]
}
