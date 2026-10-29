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
}

export const OP_SEPOLIA: KnownNetwork = {
  chainId: 11155420,
  name: 'OP Sepolia',
  rpcUrl: 'https://sepolia.optimism.io',
  paymentToken: { address: '0xD35141583f374d401fee1BFdDc35910E1D33a588', symbol: 'devEURAU', decimals: 6 }
}

export const DEFAULT_NETWORK = OP_SEPOLIA

export const KNOWN_NETWORKS: Record<number, KnownNetwork> = {
  [OP_SEPOLIA.chainId]: OP_SEPOLIA
}

export function knownNetwork(chainId: number): KnownNetwork | undefined {
  return KNOWN_NETWORKS[chainId]
}
