import { getAddress, getBytes, hashMessage, type JsonRpcProvider, Transaction, type TransactionReceipt } from 'ethers'
import type { Logger } from 'pino'
import {
  bookSpend,
  type ChainView,
  type CompiledPolicy,
  currentSpend,
  emptySpendState,
  evaluateMessage,
  evaluateTransaction,
  type SpendState
} from '../../libs/tx-policy/index.js'
import type { KeyBackend } from './key-backend.js'

export class PolicyRejection extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'PolicyRejection'
  }
}

/** A request within policy but over a rate limit; the caller may retry later (HTTP 429). */
export class RateLimited extends PolicyRejection {
  constructor(message: string) {
    super(message)
    this.name = 'RateLimited'
  }
}

export interface CallContext {
  requestId: string
  /** The Keycloak client that called (`azp`). */
  clientId: string
  /** The human the gateway acts for (`X-On-Behalf-Of`), for the audit log. */
  onBehalfOf?: string
}

export interface SendRequest {
  chainId: number
  to: string
  data?: string
  value?: string
}

export interface SendResult {
  hash: string
  from: string
  to: string
  nonce: number
  status?: number
  pending: boolean
}

/** The provider calls the signer makes; a JsonRpcProvider in production, a fake in tests. */
export type SignerProvider = Pick<
  JsonRpcProvider,
  'getFeeData' | 'estimateGas' | 'getTransactionCount' | 'broadcastTransaction' | 'waitForTransaction' | 'getTransaction'
>

export interface TransactionView {
  hash: string
  from: string
  to: string | null
  value: string
  data: string
  nonce: number
  blockNumber: number | null
  blockHash: string | null
  chainId: string
}

export const RAW_MESSAGES_PER_MINUTE = 120

/**
 * The only component that can make the wallet sign. Every request is checked against the
 * policy, every decision is logged with the caller and the human it acts for, and
 * transactions are sent one at a time with nonces this process assigns.
 *
 * Nonce and spend state live in memory: the signer runs as exactly one replica
 * (Deployment `strategy: Recreate`). On start the nonce is re-read from the chain's
 * pending count. Daily spend counters restart at zero after a restart; the hot wallet's
 * small balance bounds that.
 */
export class SigningService {
  private queue: Promise<unknown> = Promise.resolve()
  private nextNonce?: number
  private spend: SpendState = emptySpendState()
  private rawWindow: number[] = []

  constructor(
    private readonly key: KeyBackend,
    private readonly provider: SignerProvider,
    readonly chainId: number,
    private readonly policy: CompiledPolicy,
    private readonly chain: ChainView,
    private readonly log: Logger,
    private readonly receiptTimeoutMs: number
  ) {}

  get address() {
    return this.key.address
  }

  async signMessage(input: { message?: string; rawMessage?: string }, ctx: CallContext): Promise<string> {
    const decision = evaluateMessage(input, this.key.address, this.chainId)
    if (!decision.allowed) {
      this.log.warn({ ...ctx, decision: 'denied', reason: decision.reason }, 'sign-message refused')
      throw new PolicyRejection(decision.reason)
    }

    if (decision.kind === 'ocean-node-auth') {
      const now = Date.now()
      this.rawWindow = this.rawWindow.filter((t) => now - t < 60_000)
      if (this.rawWindow.length >= RAW_MESSAGES_PER_MINUTE) {
        this.log.warn({ ...ctx, decision: 'denied', reason: 'rate' }, 'sign-message rate limited')
        throw new RateLimited('too many raw message signatures, retry later')
      }
      this.rawWindow.push(now)
    }

    const digest =
      input.rawMessage !== undefined ? hashMessage(getBytes(input.rawMessage)) : hashMessage(input.message as string)
    const signature = await this.key.signDigest(digest)
    this.log.info({ ...ctx, decision: 'allowed', kind: decision.kind }, 'message signed')
    return signature.serialized
  }

  /** Serialised per wallet: one transaction is built, checked, signed and sent at a time. */
  sendTransaction(request: SendRequest, ctx: CallContext): Promise<SendResult> {
    const run = this.queue.then(() => this.send(request, ctx))
    this.queue = run.catch(() => undefined)
    return run
  }

  private async send(request: SendRequest, ctx: CallContext): Promise<SendResult> {
    if (request.chainId !== this.chainId) throw new PolicyRejection(`this signer serves chain ${this.chainId} only`)
    const from = this.key.address
    const to = getAddress(request.to)
    const value = BigInt(request.value ?? 0)
    const data = request.data ?? '0x'

    const refuse = (reason: string) => {
      this.log.warn({ ...ctx, to, selector: data.slice(0, 10), decision: 'denied', reason }, 'transaction refused')
      return new PolicyRejection(reason)
    }

    // First pass without gas: a call the policy refuses anyway is rejected before the RPC
    // simulates it, so the caller gets the policy reason rather than a revert.
    this.spend = currentSpend(this.spend)
    const precheck = await evaluateTransaction(this.policy, { to, data, value, maxGasCost: 0n }, this.chain, this.spend)
    if (!precheck.allowed) throw refuse(precheck.reason)

    const fees = await this.provider.getFeeData()
    const estimate = await this.provider.estimateGas({ from, to, data, value })
    const gasLimit = (estimate * 12n) / 10n
    const feePerGas = fees.maxFeePerGas ?? fees.gasPrice
    if (feePerGas === null) throw new Error('RPC returned no fee data')

    this.spend = currentSpend(this.spend)
    const decision = await evaluateTransaction(
      this.policy,
      { to, data, value, maxGasCost: gasLimit * feePerGas },
      this.chain,
      this.spend
    )
    if (!decision.allowed) throw refuse(decision.reason)

    const pendingCount = await this.provider.getTransactionCount(from, 'pending')
    const nonce = Math.max(pendingCount, this.nextNonce ?? 0)

    const tx = Transaction.from({
      chainId: this.chainId,
      to,
      data,
      value,
      nonce,
      gasLimit,
      ...(fees.maxFeePerGas !== null && fees.maxPriorityFeePerGas !== null
        ? { type: 2, maxFeePerGas: fees.maxFeePerGas, maxPriorityFeePerGas: fees.maxPriorityFeePerGas }
        : { type: 0, gasPrice: fees.gasPrice })
    })
    tx.signature = await this.key.signDigest(tx.unsignedHash)

    let hash: string
    try {
      const sent = await this.provider.broadcastTransaction(tx.serialized)
      hash = sent.hash
    } catch (error) {
      this.nextNonce = undefined
      this.log.error({ ...ctx, to, nonce, err: (error as Error).message }, 'broadcast failed')
      throw error
    }

    this.nextNonce = nonce + 1
    this.spend = bookSpend(this.spend, decision.book)
    this.log.info(
      { ...ctx, to, nonce, hash, contract: decision.kind, fn: decision.fn, decision: 'allowed' },
      'transaction sent'
    )

    let receipt: TransactionReceipt | null = null
    try {
      receipt = await this.provider.waitForTransaction(hash, 1, this.receiptTimeoutMs)
    } catch (error) {
      this.log.warn({ ...ctx, hash, err: (error as Error).message }, 'no receipt yet')
    }

    return { hash, from, to, nonce, status: receipt?.status ?? undefined, pending: !receipt }
  }

  async getTransaction(hash: string): Promise<TransactionView | undefined> {
    const tx = await this.provider.getTransaction(hash)
    if (!tx) return undefined
    return {
      hash: tx.hash,
      from: tx.from,
      to: tx.to,
      value: tx.value.toString(),
      data: tx.data,
      nonce: tx.nonce,
      blockNumber: tx.blockNumber,
      blockHash: tx.blockHash,
      chainId: tx.chainId.toString()
    }
  }

  async getNonce(): Promise<number> {
    const pending = await this.provider.getTransactionCount(this.key.address, 'pending')
    return Math.max(pending, this.nextNonce ?? 0)
  }

  spendToday() {
    const state = currentSpend(this.spend)
    return {
      day: state.day,
      transactions: state.transactions,
      nativeValue: state.nativeValue.toString(),
      gasCost: state.gasCost.toString(),
      tokenApprovals: Object.fromEntries([...state.tokenApprovals].map(([k, v]) => [k, v.toString()])),
      limits: {
        transactionsPerDay: this.policy.config.maxTransactionsPerDay,
        nativeValuePerTx: this.policy.config.maxNativeValuePerTx,
        nativeValuePerDay: this.policy.config.maxNativeValuePerDay,
        gasCostPerDay: this.policy.config.maxGasCostPerDay,
        tokenApprovalPerDay: this.policy.config.maxTokenApprovalPerDay
      }
    }
  }
}
