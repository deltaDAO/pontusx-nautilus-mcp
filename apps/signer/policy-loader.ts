import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { dirname, join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { getAddress } from 'ethers'
import { z } from 'zod'
import { ESCROWS_2_10_0, knownNetwork } from '../../libs/config/index.js'
import { DEFAULT_FUNCTIONS, type TxPolicyConfig } from '../../libs/tx-policy/index.js'

const require = createRequire(import.meta.url)

// beta.6 does not export its escrow allowlist from the package entry point.
const escrowModule = join(dirname(require.resolve('@deltadao/nautilus')), 'compute/escrow.js')
const { resolveEscrowPin, acceptedEscrows } = await import(pathToFileURL(escrowModule).href) as {
  resolveEscrowPin(chainId: number, explicit?: string): unknown
  acceptedEscrows(pin: unknown): { address: string }[]
}

type AddressBook = Record<string, Record<string, unknown> & { chainId: number }>

const address = z.string().regex(/^0x[0-9a-fA-F]{40}$/, 'must be a 0x address')
const addresses = z.array(address)
const amount = z.string().regex(/^\d+$/, 'must be an integer string (smallest unit)')
const count = z.number().int().nonnegative()

/** The shape of `POLICY_FILE`: every field optional, unknown fields refused (a typo must not drop a cap). */
const policyFileSchema = z
  .object({
    factory: address,
    fixedRateExchanges: addresses,
    dispensers: addresses,
    escrows: addresses,
    legacyEscrows: addresses,
    retiredEscrows: addresses,
    paymentTokens: addresses,
    escrowPayees: addresses,
    escrowMaxLockedAmount: z.record(address, amount),
    escrowMaxLockSeconds: count,
    escrowMaxLockCounts: count,
    escrowMaxExpirySeconds: count,
    escrowRequireExpiry: z.boolean(),
    functions: z.partialRecord(z.enum(Object.keys(DEFAULT_FUNCTIONS) as [string, ...string[]]), z.array(z.string())),
    maxNativeValuePerTx: amount,
    maxNativeValuePerDay: amount,
    maxTokenApprovalPerDay: z.record(address, amount),
    maxGasCostPerDay: amount,
    maxTransactionsPerDay: count
  })
  .partial()
  .strict()

function readPolicyFile(policyFile: string): Partial<TxPolicyConfig> {
  const result = policyFileSchema.safeParse(JSON.parse(readFileSync(policyFile, 'utf8')))
  if (result.success) return result.data as Partial<TxPolicyConfig>
  const lines = result.error.issues.map((issue) => `  - ${issue.path.join('.') || '(root)'}: ${issue.message}`)
  throw new Error(`Invalid POLICY_FILE ${policyFile}:\n${lines.join('\n')}`)
}

const unique = (list: string[]) => [...new Set(list.map((entry) => getAddress(entry)))]

/**
 * The policy for `chainId`: the Ocean contracts address book provides the factory,
 * exchanges, dispenser, escrows and OCEAN token; caps default to zero (nothing that costs
 * money is allowed). An operator file (`POLICY_FILE`) overrides any field and must set
 * the caps explicitly.
 *
 * `escrowAddress` (the signer's `ESCROW_ADDRESS`, set like the gateway's) pins the escrow: it
 * is then the only one compute can fund and authorise, and the chain's other known escrows
 * are retired. A pin that is no known escrow of the chain must be listed in POLICY_FILE
 * (`escrows` for v2, `legacyEscrows` for v1), or the signer refuses to start.
 */
export function loadPolicy(chainId: number, policyFile?: string, escrowAddress?: string): TxPolicyConfig {
  const book = require('@oceanprotocol/contracts/addresses/address.json') as AddressBook
  const network = Object.values(book).find((entry) => entry.chainId === chainId)
  const pick = (...keys: string[]) =>
    keys.map((key) => network?.[key]).filter((value): value is string => typeof value === 'string')

  const pin = escrowAddress ? getAddress(escrowAddress) : undefined
  const allowed = new Set(acceptedEscrows(resolveEscrowPin(chainId, pin)).map(({ address }) => getAddress(address)))
  const v1 = unique(ESCROWS_2_10_0[chainId] ?? [])
  const v2 = unique(pick('Escrow', 'EnterpriseEscrow')).filter((a) => !v1.includes(a))

  const defaults: TxPolicyConfig = {
    factory: pick('ERC721Factory')[0] ?? '',
    fixedRateExchanges: pick('FixedPrice', 'FixedPriceEnterprise'),
    dispensers: pick('Dispenser'),
    escrows: v2,
    legacyEscrows: v1,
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

  const override = policyFile ? readPolicyFile(policyFile) : {}
  const policy: TxPolicyConfig = {
    ...defaults,
    ...override,
    functions: { ...defaults.functions, ...(override.functions ?? {}) }
  }

  if (!policy.factory) throw new Error(`no ERC721Factory known for chain ${chainId}; set "factory" in POLICY_FILE`)
  // The policy file can restrict the gateway allowlist and supply generations for custom
  // deployments. Anything left out of the intersection remains available for recovery.
  const retired = unique(policy.retiredEscrows ?? [])
  if (pin && retired.includes(pin)) throw new Error(`ESCROW_ADDRESS ${pin} is retired in POLICY_FILE`)
  for (const escrow of retired) allowed.delete(escrow)
  const listedV2 = unique(policy.escrows)
  const listedV1 = unique(policy.legacyEscrows ?? [])
  policy.escrows = listedV2.filter((a) => allowed.has(a))
  policy.legacyEscrows = listedV1.filter((a) => allowed.has(a))
  const fundable = new Set([...policy.escrows, ...policy.legacyEscrows])
  policy.retiredEscrows = unique([...v1, ...v2, ...listedV1, ...listedV2, ...retired])
    .filter((a) => !fundable.has(a))
  if (pin && !fundable.has(pin))
    throw new Error(
      `ESCROW_ADDRESS ${pin} is not a known escrow of chain ${chainId} (contracts 3.2 or 2.10.0 address book); ` +
        'list it in POLICY_FILE under "escrows" (Escrow v2) or "legacyEscrows" (Escrow v1)'
    )
  return policy
}
