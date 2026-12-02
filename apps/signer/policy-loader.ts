import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { knownNetwork } from '../../libs/config/index.js'
import { DEFAULT_FUNCTIONS, type TxPolicyConfig } from '../../libs/tx-policy/index.js'

const require = createRequire(import.meta.url)

type AddressBook = Record<string, Record<string, unknown> & { chainId: number }>

/**
 * The policy for `chainId`: the Ocean contracts address book provides the factory,
 * exchanges, dispenser, escrows and OCEAN token; caps default to zero (nothing that costs
 * money is allowed). An operator file (`POLICY_FILE`) overrides any field and must set
 * the caps explicitly.
 */
export function loadPolicy(chainId: number, policyFile?: string): TxPolicyConfig {
  const book = require('@oceanprotocol/contracts/addresses/address.json') as AddressBook
  const network = Object.values(book).find((entry) => entry.chainId === chainId)
  const pick = (...keys: string[]) =>
    keys.map((key) => network?.[key]).filter((value): value is string => typeof value === 'string')

  const defaults: TxPolicyConfig = {
    factory: pick('ERC721Factory')[0] ?? '',
    fixedRateExchanges: pick('FixedPrice', 'FixedPriceEnterprise'),
    dispensers: pick('Dispenser'),
    // v2 from the address book, plus the v1 escrows nodes still quote on this chain.
    escrows: [...pick('Escrow', 'EnterpriseEscrow'), ...(knownNetwork(chainId)?.legacyEscrows ?? [])],
    // OCEAN from the address book, plus the network's default payment token (devEURAU on
    // OP Sepolia), so approvals to recognised spenders are possible in it.
    paymentTokens: [...pick('Ocean'), ...(knownNetwork(chainId)?.paymentToken ? [knownNetwork(chainId)!.paymentToken!.address] : [])],
    escrowPayees: [],
    functions: DEFAULT_FUNCTIONS,
    maxNativeValuePerTx: '0',
    maxNativeValuePerDay: '0',
    maxTokenApprovalPerDay: {},
    maxGasCostPerDay: '0',
    maxTransactionsPerDay: 0
  }

  const override = policyFile ? (JSON.parse(readFileSync(policyFile, 'utf8')) as Partial<TxPolicyConfig>) : {}
  const policy: TxPolicyConfig = {
    ...defaults,
    ...override,
    functions: { ...defaults.functions, ...(override.functions ?? {}) }
  }

  if (!policy.factory) throw new Error(`no ERC721Factory known for chain ${chainId}; set "factory" in POLICY_FILE`)
  return policy
}
