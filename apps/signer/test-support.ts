/**
 * Test doubles for the signer's unit tests: a fake RPC provider, a fake factory view and a
 * policy over made-up contract addresses. Not used at runtime.
 */
import { FeeData, getAddress, Transaction, type TransactionReceipt, Wallet } from 'ethers'
import { pino } from 'pino'
import {
  type ChainView,
  type CompiledPolicy,
  compilePolicy,
  type ContractKind,
  DEFAULT_FUNCTIONS,
  type TxPolicyConfig
} from '../../libs/tx-policy/index.js'
import type { SignerProvider } from './signing.service.js'

const addr = (digit: string) => getAddress(`0x${digit.repeat(40)}`)

export const ADDR = {
  factory: addr('1'),
  fre: addr('2'),
  dispenser: addr('3'),
  escrow: addr('4'),
  ocean: addr('5'),
  nft: addr('6'),
  datatoken: addr('7'),
  stranger: addr('8'),
  legacyEscrow: addr('9'),
  retiredEscrow: addr('a')
}

export function testPolicyConfig(overrides: Partial<TxPolicyConfig> = {}): TxPolicyConfig {
  return {
    factory: ADDR.factory,
    fixedRateExchanges: [ADDR.fre],
    dispensers: [ADDR.dispenser],
    escrows: [ADDR.escrow],
    legacyEscrows: [ADDR.legacyEscrow],
    retiredEscrows: [ADDR.retiredEscrow],
    paymentTokens: [ADDR.ocean],
    functions: DEFAULT_FUNCTIONS,
    maxNativeValuePerTx: '100',
    maxNativeValuePerDay: '150',
    maxTokenApprovalPerDay: { [ADDR.ocean]: '1000' },
    maxGasCostPerDay: (10n ** 18n).toString(),
    maxTransactionsPerDay: 50,
    ...overrides
  }
}

export function testPolicy(overrides: Partial<TxPolicyConfig> = {}): CompiledPolicy {
  return compilePolicy(testPolicyConfig(overrides))
}

/** Calldata for `fn` on a `kind` contract: the encoded call, or the selector plus zero words. */
export function calldata(policy: CompiledPolicy, kind: ContractKind, fn: string, args?: unknown[]): string {
  const iface = policy.interfaces[kind]
  if (args) return iface.encodeFunctionData(fn, args)
  let selector: string | undefined
  iface.forEachFunction((fragment) => {
    if (fragment.name === fn) selector ??= fragment.selector
  })
  if (!selector) throw new Error(`no ${fn} in ${kind}`)
  return `${selector}${'00'.repeat(64)}`
}

export const fakeChain: ChainView = {
  isFactoryNft: async (address) => getAddress(address) === ADDR.nft,
  isFactoryDatatoken: async (address) => getAddress(address) === ADDR.datatoken
}

/** Records every call; the pending nonce on "chain" stays where the test puts it. */
export class FakeProvider {
  calls: string[] = []
  broadcast: Transaction[] = []
  pendingCount = 0
  gas = 100_000n
  fees = new FeeData(null, 2_000_000_000n, 1_000_000_000n)
  /** Delay inside broadcastTransaction, to let concurrent calls overlap. */
  broadcastDelayMs = 0
  failBroadcast = false
  receipt: Partial<TransactionReceipt> | null = { status: 1 }

  async getFeeData() {
    this.calls.push('getFeeData')
    return this.fees
  }

  async estimateGas() {
    this.calls.push('estimateGas')
    return this.gas
  }

  async getTransactionCount() {
    this.calls.push('getTransactionCount')
    return this.pendingCount
  }

  async broadcastTransaction(serialized: string) {
    this.calls.push('broadcastTransaction')
    if (this.broadcastDelayMs) await new Promise((resolve) => setTimeout(resolve, this.broadcastDelayMs))
    if (this.failBroadcast) throw new Error('nonce too low')
    const tx = Transaction.from(serialized)
    this.broadcast.push(tx)
    return { hash: tx.hash as string }
  }

  async waitForTransaction() {
    this.calls.push('waitForTransaction')
    return this.receipt
  }

  async getTransaction(hash: string) {
    this.calls.push('getTransaction')
    const tx = this.broadcast.find((candidate) => candidate.hash === hash)
    if (!tx) return null
    return {
      hash: tx.hash,
      from: tx.from,
      to: tx.to,
      value: tx.value,
      data: tx.data,
      nonce: tx.nonce,
      blockNumber: 1,
      blockHash: `0x${'ab'.repeat(32)}`,
      chainId: tx.chainId
    }
  }

  asProvider(): SignerProvider {
    return this as unknown as SignerProvider
  }
}

/** A logger that keeps its lines in memory, so tests can check what was (not) logged. */
export function memoryLogger() {
  const lines: string[] = []
  const log = pino({ level: 'debug' }, { write: (line: string) => void lines.push(line) })
  return { log, lines }
}

/** A fresh throwaway key per test. */
export function randomPrivateKey(): string {
  return Wallet.createRandom().privateKey
}
