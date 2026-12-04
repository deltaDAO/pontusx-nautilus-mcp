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
 * 2.x, still deployed on Pontus-X). nautilus calls each with its own ABI. Each escrow is
 * listed under its generation (`escrows` v2, `legacyEscrows` v1), and only that
 * generation's `authorize` selectors are allowed on it. Every argument of `authorize`,
 * `authorizeMultiple`, `deposit` and `depositMultiple` is decoded and checked. Retired
 * escrows (`retiredEscrows`) allow only `withdraw` and revoking (all-zero) authorisations.
 */

export type ContractKind = 'factory' | 'nft' | 'datatoken' | 'fixedRate' | 'dispenser' | 'escrow' | 'paymentToken'

export interface TxPolicyConfig {
  factory: string
  fixedRateExchanges: string[]
  dispensers: string[]
  /** Escrow v2 contracts (contracts 3.x, `authorize` with an expiry). */
  escrows: string[]
  /** Escrow v1 contracts (contracts 2.x) still in use. */
  legacyEscrows?: string[]
  /**
   * Escrows no longer used for compute, of either generation: only `withdraw` and revoking
   * `authorize` (all limits zero) are allowed, to recover funds and end authorisations.
   */
  retiredEscrows?: string[]
  /** ERC20s the wallet pays with. Only `approve` to a recognised spender is allowed. */
  paymentTokens: string[]
  /**
   * Payees (compute node operators' provider addresses) the escrow may authorise to lock
   * and claim funds. Escrow `authorize` to anyone else is refused; empty means no compute.
   */
  escrowPayees?: string[]
  /**
   * Largest `maxLockedAmount` an escrow authorisation may grant, per payment token, in the
   * token's smallest unit. Default: the token's `maxTokenApprovalPerDay` (0 without one).
   */
  escrowMaxLockedAmount?: Record<string, string>
  /** Largest `maxLockSeconds` an authorisation may grant. Default 8 days. */
  escrowMaxLockSeconds?: number
  /** Largest `maxLockCounts` (concurrent locks) an authorisation may grant. Default 20. */
  escrowMaxLockCounts?: number
  /** Escrow v2: latest `expiryTimestamp`, in seconds from now. Default 9 days. */
  escrowMaxExpirySeconds?: number
  /**
   * Escrow v2: refuse `expiryTimestamp` 0 (never expires). Default false, because nautilus
   * 2.0.0-beta.4 authorises a payee for the first time with expiry 0.
   */
  escrowRequireExpiry?: boolean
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

/**
 * Escrow authorisation limits when the policy sets none, derived from what nautilus
 * 2.0.0-beta.4 sends (`compute/escrow.js` `planEscrow` / `fundEscrow`):
 *   - maxLockedAmount = the payee's current locked amount + this job's quoted amount. The
 *     default cap is the token's daily approval cap, which already bounds what can be
 *     deposited in a day.
 *   - maxLockSeconds = the node's `minLockSeconds` = maxJobDuration + queue wait + the node's
 *     claim timeout (ocean-node default 3600 s). The gateway caps maxJobDurationSeconds at
 *     7 days, so 8 days leaves a day for the claim timeout and queue wait.
 *   - maxLockCounts = the payee's current open locks + 1. The gateway starts jobs one at a
 *     time per wallet, but jobs run concurrently on the node; 20 open locks is ample.
 *   - expiryTimestamp (v2) = 0 for a first authorisation; an expiring one is moved to
 *     chain time + minLockSeconds + 120 s, so the expiry cap is the lock cap plus a day.
 * nautilus keeps a value set higher before (max(current, needed)), so an authorisation made
 * outside nautilus above these caps makes its next `authorize` fail here.
 */
export const DEFAULT_ESCROW_LIMITS = {
  maxLockSeconds: 8 * 24 * 3600,
  maxLockCounts: 20,
  maxExpirySeconds: 9 * 24 * 3600
}

export type EscrowGeneration = 'v1' | 'v2' | 'retired'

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
/** Selectors of Escrow v1's `authorize` and `authorizeMultiple`; v2's differ (extra expiry). */
const V1_AUTHORIZE_SELECTORS = new Set<string>()
new Interface(ESCROW_V1_ABI).forEachFunction((fragment) => V1_AUTHORIZE_SELECTORS.add(fragment.selector))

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
  /** Escrow address -> generation, which decides the `authorize` selectors allowed on it. */
  escrowGenerations: Map<string, EscrowGeneration>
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
  config.paymentTokens.forEach((a) => add(a, 'paymentToken'))

  const escrowGenerations = new Map<string, EscrowGeneration>()
  const listed = (generation: EscrowGeneration, addresses: string[] = []) => {
    for (const raw of addresses) {
      const escrow = getAddress(raw)
      const previous = escrowGenerations.get(escrow)
      if (previous && previous !== generation)
        throw new Error(`policy: escrow ${escrow} is listed as both ${previous} and ${generation} (escrows: v2, legacyEscrows: v1)`)
      escrowGenerations.set(escrow, generation)
      add(escrow, 'escrow')
    }
  }
  listed('v2', config.escrows)
  listed('v1', config.legacyEscrows)
  // An escrow in use is not retired, whatever the defaults say.
  for (const raw of config.retiredEscrows ?? []) {
    const escrow = getAddress(raw)
    if (escrowGenerations.has(escrow)) continue
    escrowGenerations.set(escrow, 'retired')
    add(escrow, 'escrow')
  }

  return { config, interfaces, selectors, fixed, escrowGenerations }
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
  state: SpendState,
  now = new Date()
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
    // A retired escrow takes no deposit, so an approval to it would only stand unused.
    if (policy.escrowGenerations.get(spender) === 'retired') return deny(`approve to retired escrow ${spender} is not allowed`)
    if (kind === 'paymentToken') {
      const cap = config.maxTokenApprovalPerDay[to] ?? config.maxTokenApprovalPerDay[to.toLowerCase()]
      if (cap === undefined) return deny(`no daily approval cap configured for token ${to}`)
      const today = state.tokenApprovals.get(to) ?? 0n
      if (today + amount > BigInt(cap)) return deny(`approval exceeds the daily cap for token ${to}`)
      book.token = { address: to, amount }
    }
  }

  if (kind === 'escrow') {
    const refusal = checkEscrowCall(policy, to, selector, fn, data, now)
    if (refusal) return deny(refusal)
  }

  return { allowed: true, kind, fn, book }
}

/** One authorisation of `authorize` or an element of `authorizeMultiple`. */
interface EscrowGrant {
  token: string
  payee: string
  maxLockedAmount: bigint
  maxLockSeconds: bigint
  maxLockCounts: bigint
  /** v2 only. */
  expiryTimestamp?: bigint
}

const sameAddress = (list: string[] | undefined, address: string) =>
  (list ?? []).some((entry) => getAddress(entry) === address)

/** A per-token value from a map keyed by address, in any letter case. */
function perToken(map: Record<string, string> | undefined, token: string): string | undefined {
  for (const [key, value] of Object.entries(map ?? {})) if (getAddress(key) === token) return value
  return undefined
}

/** Decodes `authorize` / `authorizeMultiple` (v1 or v2, by selector) into grants. */
function decodeGrants(policy: CompiledPolicy, selector: string, data: string): EscrowGrant[] {
  const decoded = policy.interfaces.escrow.decodeFunctionData(selector, data)
  const fields = Array.from(decoded) as unknown[]
  const multiple = Array.isArray(fields[0])
  const columns = fields.map((field) => (multiple ? Array.from(field as unknown[]) : [field]))
  const count = columns[0].length
  if (columns.some((column) => column.length !== count)) throw new Error('array lengths differ')
  return Array.from({ length: count }, (_, i) => ({
    token: getAddress(columns[0][i] as string),
    payee: getAddress(columns[1][i] as string),
    maxLockedAmount: BigInt(columns[2][i] as bigint),
    maxLockSeconds: BigInt(columns[3][i] as bigint),
    maxLockCounts: BigInt(columns[4][i] as bigint),
    ...(columns.length > 5 ? { expiryTimestamp: BigInt(columns[5][i] as bigint) } : {})
  }))
}

/** All limits zero: the payee can lock nothing. Revoking is always safe. */
const isRevocation = (grant: EscrowGrant) => grant.maxLockedAmount === 0n && grant.maxLockSeconds === 0n && grant.maxLockCounts === 0n

function checkGrant(config: TxPolicyConfig, grant: EscrowGrant, now: Date): string | undefined {
  if (isRevocation(grant)) return undefined
  if (!sameAddress(config.paymentTokens, grant.token)) return `escrow token ${grant.token} is not in paymentTokens`
  if (!sameAddress(config.escrowPayees, grant.payee)) return `escrow payee ${grant.payee} is not in escrowPayees`
  const amountCap = perToken(config.escrowMaxLockedAmount, grant.token) ?? perToken(config.maxTokenApprovalPerDay, grant.token) ?? '0'
  if (grant.maxLockedAmount > BigInt(amountCap))
    return `escrow maxLockedAmount ${grant.maxLockedAmount} exceeds the cap of ${amountCap} for token ${grant.token}`
  const secondsCap = config.escrowMaxLockSeconds ?? DEFAULT_ESCROW_LIMITS.maxLockSeconds
  if (grant.maxLockSeconds > BigInt(secondsCap)) return `escrow maxLockSeconds ${grant.maxLockSeconds} exceeds the cap of ${secondsCap}`
  const countCap = config.escrowMaxLockCounts ?? DEFAULT_ESCROW_LIMITS.maxLockCounts
  if (grant.maxLockCounts > BigInt(countCap)) return `escrow maxLockCounts ${grant.maxLockCounts} exceeds the cap of ${countCap}`
  if (grant.expiryTimestamp !== undefined) {
    if (grant.expiryTimestamp === 0n) {
      if (config.escrowRequireExpiry) return 'escrow authorisation without expiry (expiryTimestamp 0) is not allowed'
    } else {
      const latest = BigInt(Math.floor(now.getTime() / 1000) + (config.escrowMaxExpirySeconds ?? DEFAULT_ESCROW_LIMITS.maxExpirySeconds))
      if (grant.expiryTimestamp > latest) return `escrow expiryTimestamp ${grant.expiryTimestamp} is later than ${latest}`
    }
  }
  return undefined
}

/** Argument checks for an escrow call; the reason to refuse it, if any. */
function checkEscrowCall(policy: CompiledPolicy, escrow: string, selector: string, fn: string, data: string, now: Date): string | undefined {
  const { config } = policy
  const generation = policy.escrowGenerations.get(escrow)

  if (fn === 'authorize' || fn === 'authorizeMultiple') {
    const v1 = V1_AUTHORIZE_SELECTORS.has(selector)
    if (generation === 'v1' && !v1) return `escrow ${escrow} is Escrow v1: the v2 ${fn} is not allowed on it`
    if (generation === 'v2' && v1) return `escrow ${escrow} is Escrow v2: the v1 ${fn} is not allowed on it`
    let grants: EscrowGrant[]
    try {
      grants = decodeGrants(policy, selector, data)
    } catch {
      return `malformed ${fn} call`
    }
    if (generation === 'retired') {
      if (!grants.every(isRevocation)) return `escrow ${escrow} is retired: only revoking authorisations (all limits 0) are allowed`
      return undefined
    }
    for (const grant of grants) {
      const refusal = checkGrant(config, grant, now)
      if (refusal) return refusal
    }
    return undefined
  }

  if (generation === 'retired' && fn !== 'withdraw') return `escrow ${escrow} is retired: only withdraw and revoking authorize are allowed`

  if (fn === 'deposit' || fn === 'depositMultiple') {
    let tokens: string[]
    try {
      const raw = policy.interfaces.escrow.decodeFunctionData(selector, data)[0] as string | string[]
      tokens = (typeof raw === 'string' ? [raw] : Array.from(raw)).map((token) => getAddress(token))
    } catch {
      return `malformed ${fn} call`
    }
    const stranger = tokens.find((token) => !sameAddress(config.paymentTokens, token))
    if (stranger) return `escrow deposit token ${stranger} is not in paymentTokens`
  }
  return undefined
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
