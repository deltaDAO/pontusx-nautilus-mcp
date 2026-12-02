import { createRequire } from 'node:module'
import { FunctionFragment, getAddress, Interface, type InterfaceAbi, type JsonFragment } from 'ethers'

/**
 * The signer's transaction policy: what the organisation wallet may sign, whoever asks.
 * It is enforced in the signer process only. A compromised gateway can therefore do no
 * more than what this file allows, up to the daily caps.
 *
 * Contracts are recognised in two ways:
 *   - fixed addresses from the configuration (factory, exchanges, dispensers, escrows,
 *     payment tokens);
 *   - NFTs and datatokens *created by the configured ERC721Factory*, checked on chain via
 *     `erc721List(address)` / `erc20List(address)`. Publishing creates these, so they
 *     cannot be listed in advance.
 *
 * Function selectors come from the official Ocean contract ABIs, by function name.
 *
 * Escrows come in two generations: v2 (`@oceanprotocol/contracts` 3.2, ocean.js 10's ABI,
 * the escrows its address book names), whose `authorize` takes an expiry, and v1 (contracts
 * 2.x, still deployed on Pontus-X). nautilus calls each with its own ABI, so both
 * `authorize` signatures are allowed and decoded by selector.
 */

export type ContractKind = 'factory' | 'nft' | 'datatoken' | 'fixedRate' | 'dispenser' | 'escrow' | 'paymentToken'

export interface TxPolicyConfig {
  factory: string
  fixedRateExchanges: string[]
  dispensers: string[]
  escrows: string[]
  /** ERC20s the wallet pays with. Only `approve` to a recognised spender is allowed. */
  paymentTokens: string[]
  /**
   * Payees (compute node operators' provider addresses) the escrow may authorise to lock
   * and claim funds. Escrow `authorize` to anyone else is refused; empty means no compute.
   */
  escrowPayees?: string[]
  /** Allowed function names per contract kind. */
  functions: Record<ContractKind, string[]>
  /** Native coin value, in wei. */
  maxNativeValuePerTx: string
  maxNativeValuePerDay: string
  /** Approved amount per payment token per UTC day, in the token's smallest unit. */
  maxTokenApprovalPerDay: Record<string, string>
  /** Gas cost (gasLimit * maxFeePerGas) per UTC day, in wei. */
  maxGasCostPerDay: string
  maxTransactionsPerDay: number
}

export const DEFAULT_FUNCTIONS: Record<ContractKind, string[]> = {
  factory: [
    'createNftWithErc20',
    'createNftWithErc20WithFixedRate',
    'createNftWithErc20WithDispenser',
    'startMultipleTokenOrder',
    'reuseMultipleTokenOrder'
  ],
  // No transfers, approvals, executeCall, manager or role changes on NFTs.
  nft: ['setMetaData', 'setMetaDataState', 'setMetaDataAndTokenURI', 'setTokenURI', 'createERC20'],
  datatoken: [
    'startOrder',
    'reuseOrder',
    'buyFromFreAndOrder',
    'buyFromDispenserAndOrder',
    'createFixedRate',
    'createDispenser',
    'approve'
  ],
  fixedRate: ['buyDT', 'setRate', 'toggleExchangeState'],
  dispenser: ['dispense', 'activate', 'deactivate'],
  escrow: ['deposit', 'depositMultiple', 'authorize', 'authorizeMultiple', 'withdraw'],
  paymentToken: ['approve']
}

const require = createRequire(import.meta.url)
const ARTIFACTS: Record<ContractKind, string[]> = {
  factory: ['ERC721Factory.sol/ERC721Factory.json'],
  nft: ['templates/ERC721Template.sol/ERC721Template.json'],
  datatoken: [
    'templates/ERC20Template.sol/ERC20Template.json',
    'templates/ERC20TemplateEnterprise.sol/ERC20TemplateEnterprise.json',
    'templates/ERC20Template4.sol/ERC20Template4.json'
  ],
  fixedRate: [
    'pools/fixedRate/FixedRateExchange.sol/FixedRateExchange.json',
    'pools/fixedRate/FixedRateExchangeEnterprise.sol/FixedRateExchangeEnterprise.json'
  ],
  dispenser: ['pools/dispenser/Dispenser.sol/Dispenser.json'],
  escrow: ['escrow/Escrow.sol/Escrow.json', 'escrow/EnterpriseEscrow.sol/EnterpriseEscrow.json'],
  paymentToken: ['interfaces/IERC20Template.sol/IERC20Template.json']
}

const address = (name: string) => ({ name, type: 'address' })
const uint = (name: string) => ({ name, type: 'uint256' })
const array = (fragment: { name: string; type: string }) => ({ ...fragment, type: `${fragment.type}[]` })
const V1_AUTHORIZE = [address('token'), address('payee'), uint('maxLockedAmount'), uint('maxLockSeconds'), uint('maxLockCounts')]

/** Escrow v1's `authorize` and `authorizeMultiple` (contracts 2.x), which contracts 3.2 no longer ships. */
export const ESCROW_V1_ABI = [
  { type: 'function', name: 'authorize', stateMutability: 'nonpayable', inputs: V1_AUTHORIZE, outputs: [] },
  { type: 'function', name: 'authorizeMultiple', stateMutability: 'nonpayable', inputs: V1_AUTHORIZE.map(array), outputs: [] }
]

function loadInterface(kind: ContractKind): Interface {
  const abi: unknown[] = kind === 'escrow' ? [...ESCROW_V1_ABI] : []
  for (const artifact of ARTIFACTS[kind]) {
    const json = require(`@oceanprotocol/contracts/artifacts/contracts/${artifact}`) as { abi: unknown[] }
    abi.push(...json.abi)
  }
  // Only functions matter for selector lookup. Template versions repeat the same functions
  // (and each has a constructor), so keep one fragment per signature: ethers would
  // otherwise warn about duplicate definitions or find `approve` ambiguous.
  const seen = new Set<string>()
  const unique = abi.filter((fragment) => {
    if ((fragment as { type?: string }).type !== 'function') return false
    const key = FunctionFragment.from(fragment as JsonFragment).format('sighash')
    if (seen.has(key)) return false
    seen.add(key)
    return true
  })
  return new Interface(unique as InterfaceAbi)
}

export interface CompiledPolicy {
  config: TxPolicyConfig
  interfaces: Record<ContractKind, Interface>
  /** Allowed selector -> function name, per kind. */
  selectors: Record<ContractKind, Map<string, string>>
  fixed: Map<string, ContractKind>
}

export function compilePolicy(config: TxPolicyConfig): CompiledPolicy {
  const kinds = Object.keys(DEFAULT_FUNCTIONS) as ContractKind[]
  const interfaces = {} as Record<ContractKind, Interface>
  const selectors = {} as Record<ContractKind, Map<string, string>>

  for (const kind of kinds) {
    interfaces[kind] = loadInterface(kind)
    selectors[kind] = new Map()
    for (const name of config.functions[kind] ?? []) {
      let found = false
      interfaces[kind].forEachFunction((fragment) => {
        if (fragment.name === name) {
          selectors[kind].set(fragment.selector, name)
          found = true
        }
      })
      if (!found) throw new Error(`policy: no function ${name} in the ${kind} ABI`)
    }
  }

  const fixed = new Map<string, ContractKind>()
  const add = (address: string, kind: ContractKind) => fixed.set(getAddress(address), kind)
  add(config.factory, 'factory')
  config.fixedRateExchanges.forEach((a) => add(a, 'fixedRate'))
  config.dispensers.forEach((a) => add(a, 'dispenser'))
  config.escrows.forEach((a) => add(a, 'escrow'))
  config.paymentTokens.forEach((a) => add(a, 'paymentToken'))

  return { config, interfaces, selectors, fixed }
}

/** On-chain lookups the policy needs. */
export interface ChainView {
  isFactoryNft(address: string): Promise<boolean>
  isFactoryDatatoken(address: string): Promise<boolean>
}

/** What the wallet has done today (UTC), kept by the signer. */
export interface SpendState {
  day: string
  nativeValue: bigint
  gasCost: bigint
  transactions: number
  tokenApprovals: Map<string, bigint>
}

export function emptySpendState(now = new Date()): SpendState {
  return {
    day: now.toISOString().slice(0, 10),
    nativeValue: 0n,
    gasCost: 0n,
    transactions: 0,
    tokenApprovals: new Map()
  }
}

export interface ProposedTx {
  to?: string
  data?: string
  value?: bigint
  /** gasLimit * maxFeePerGas: the most this transaction can cost in gas. */
  maxGasCost: bigint
}

export type PolicyDecision =
  | {
      allowed: true
      kind: ContractKind
      fn: string
      /** Spend to book in `SpendState` once the transaction is sent. */
      book: { nativeValue: bigint; gasCost: bigint; token?: { address: string; amount: bigint } }
    }
  | { allowed: false; reason: string }

const deny = (reason: string): PolicyDecision => ({ allowed: false, reason })

async function classify(policy: CompiledPolicy, to: string, chain: ChainView): Promise<ContractKind | undefined> {
  const fixed = policy.fixed.get(to)
  if (fixed) return fixed
  if (await chain.isFactoryNft(to)) return 'nft'
  if (await chain.isFactoryDatatoken(to)) return 'datatoken'
  return undefined
}

/** Whether `spender` is a contract the wallet may approve tokens to. */
async function isAllowedSpender(policy: CompiledPolicy, spender: string, chain: ChainView): Promise<boolean> {
  const kind = await classify(policy, spender, chain)
  return kind !== undefined && kind !== 'paymentToken' && kind !== 'nft'
}

export async function evaluateTransaction(
  policy: CompiledPolicy,
  tx: ProposedTx,
  chain: ChainView,
  state: SpendState
): Promise<PolicyDecision> {
  const { config } = policy
  const value = tx.value ?? 0n

  if (!tx.to) return deny('contract creation is not allowed')
  let to: string
  try {
    to = getAddress(tx.to)
  } catch {
    return deny('invalid destination address')
  }

  if (state.transactions + 1 > config.maxTransactionsPerDay)
    return deny(`daily transaction limit of ${config.maxTransactionsPerDay} reached`)
  if (value > BigInt(config.maxNativeValuePerTx)) return deny('native value exceeds the per-transaction cap')
  if (state.nativeValue + value > BigInt(config.maxNativeValuePerDay)) return deny('native value exceeds the daily cap')
  if (state.gasCost + tx.maxGasCost > BigInt(config.maxGasCostPerDay)) return deny('daily gas budget exhausted')

  const data = tx.data ?? '0x'
  if (data.length < 10) return deny('plain transfers and calls without a function selector are not allowed')
  const selector = data.slice(0, 10).toLowerCase()

  const kind = await classify(policy, to, chain)
  if (!kind) return deny(`${to} is not a recognised Ocean contract`)

  const fn = policy.selectors[kind].get(selector)
  if (!fn) return deny(`function ${selector} is not allowed on a ${kind} contract`)

  const book: Extract<PolicyDecision, { allowed: true }>['book'] = { nativeValue: value, gasCost: tx.maxGasCost }

  if (fn === 'approve') {
    let spender: string
    let amount: bigint
    try {
      const decoded = policy.interfaces[kind].decodeFunctionData('approve', data)
      spender = getAddress(decoded[0] as string)
      amount = BigInt(decoded[1] as bigint)
    } catch {
      return deny('malformed approve call')
    }
    if (!(await isAllowedSpender(policy, spender, chain))) return deny(`approve to ${spender} is not allowed`)
    if (kind === 'paymentToken') {
      const cap = config.maxTokenApprovalPerDay[to] ?? config.maxTokenApprovalPerDay[to.toLowerCase()]
      if (cap === undefined) return deny(`no daily approval cap configured for token ${to}`)
      const today = state.tokenApprovals.get(to) ?? 0n
      if (today + amount > BigInt(cap)) return deny(`approval exceeds the daily cap for token ${to}`)
      book.token = { address: to, amount }
    }
  }

  if (kind === 'escrow' && (fn === 'authorize' || fn === 'authorizeMultiple')) {
    let payees: string[]
    try {
      // By selector: v1 and v2 share the name, and the payee is the second argument of both.
      const decoded = policy.interfaces.escrow.decodeFunctionData(selector, data)
      const raw = decoded[1] as string | string[]
      payees = (Array.isArray(raw) ? raw : [raw]).map((payee) => getAddress(payee))
    } catch {
      return deny(`malformed ${fn} call`)
    }
    const allowed = new Set((config.escrowPayees ?? []).map((payee) => getAddress(payee)))
    const stranger = payees.find((payee) => !allowed.has(payee))
    if (stranger) return deny(`escrow payee ${stranger} is not in escrowPayees`)
  }

  return { allowed: true, kind, fn, book }
}

/** Books an allowed, sent transaction. Resets the counters on a new UTC day. */
export function bookSpend(state: SpendState, book: Extract<PolicyDecision, { allowed: true }>['book'], now = new Date()): SpendState {
  const current = state.day === now.toISOString().slice(0, 10) ? state : emptySpendState(now)
  current.transactions += 1
  current.nativeValue += book.nativeValue
  current.gasCost += book.gasCost
  if (book.token)
    current.tokenApprovals.set(book.token.address, (current.tokenApprovals.get(book.token.address) ?? 0n) + book.token.amount)
  return current
}

/** Rolls the state over at UTC midnight before a check. */
export function currentSpend(state: SpendState, now = new Date()): SpendState {
  return state.day === now.toISOString().slice(0, 10) ? state : emptySpendState(now)
}
