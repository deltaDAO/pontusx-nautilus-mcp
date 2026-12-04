import { Inject, Injectable } from '@nestjs/common'
import {
  AccessKeyTokenSource,
  WalletApi2VcSigner,
  createLogger,
  type EscrowPaymentQuote,
  type LogEvent,
  type LoggingLevel,
  Nautilus,
  type ProviderFeeQuote,
  type RemoteStore
} from '@deltadao/nautilus'
import { Contract, formatEther, formatUnits, getAddress, JsonRpcProvider, parseUnits, type Provider } from 'ethers'
import type { Logger } from 'pino'
import { guardOutput } from '../../../libs/secrets/index.js'
import {
  GATEWAY_CONFIG,
  type GatewayConfig,
  LOGGER,
  type NautilusProvider,
  SECRET_REGISTRY,
  type SecretRegistry,
  WALLET_SIGNER,
  type WalletSigner,
  WALTID,
  type WaltIdService
} from '../contracts.js'
import { actorFor } from '../integrations/waltid/presentation.js'
import type { SignerClient } from '../signer/signer-client.js'
import { assertDdoSigningKey, resolveDdoVerificationKey } from './ddo-signing.js'
import { createRemoteStore } from './remote-store.js'

export interface PaymentToken {
  address: string
  decimals: number
  symbol: string
}

const ERC20 = ['function decimals() view returns (uint8)', 'function symbol() view returns (string)']

const LEVELS: Record<GatewayConfig['LOG_LEVEL'], LoggingLevel> = {
  fatal: 'error',
  error: 'error',
  warn: 'warn',
  info: 'info',
  debug: 'debug',
  trace: 'trace'
}

/**
 * The config the gateway passes to `Nautilus.create`: the chain, its RPC and the node, and
 * `escrow` only when the operator set ESCROW_ADDRESS.
 *
 * It names no exchange, dispenser or escrow of its own (and spreads no ocean.js
 * `ConfigHelper` config), so nautilus's defaults for the chain apply: new fixed-rate pricing
 * on the chain's `FixedPriceEnterprise` (`getOceanConfig().fixedRateExchangeAddress`), and
 * paid compute funding the chain's `EnterpriseEscrow`, or on OP Sepolia also the Escrow v1
 * `EnterpriseEscrow` pontusx-node quotes. A `ConfigHelper` config would put back the plain
 * `FixedPrice`, and its `escrow` the plain `Escrow`.
 */
export function nautilusConfig(c: Pick<GatewayConfig, 'CHAIN_ID' | 'RPC_URL' | 'OCEAN_NODE_URL' | 'ESCROW_ADDRESS'>) {
  return {
    chainId: c.CHAIN_ID,
    nodeUri: c.RPC_URL,
    oceanNodeUri: c.OCEAN_NODE_URL,
    ...(c.ESCROW_ADDRESS ? { escrow: c.ESCROW_ADDRESS } : {})
  }
}

/**
 * The wallet's one nautilus instance, built once. It presents credentials from the
 * organisation's wallet-api2 with the organisation's access key (WaltIdService).
 */
@Injectable()
export class NautilusService implements NautilusProvider {
  private instance?: Promise<Nautilus>
  private signingWallet?: ReturnType<typeof WalletApi2VcSigner.withAccessKey>

  ddoSigner() {
    const c = this.config
    return this.signingWallet ??= WalletApi2VcSigner.withAccessKey({
      gateway: AccessKeyTokenSource.gatewayUrl(c.PONTUSX_WALLET_URL),
      ...(c.PONTUSX_ACCESS_KEY_FILE ? { accessKeyFile: c.PONTUSX_ACCESS_KEY_FILE } : { accessKey: c.PONTUSX_ACCESS_KEY }),
      organization: c.PONTUSX_ORGANIZATION,
      allowInsecureTransport: c.ALLOW_INSECURE_HTTP,
      signer: this.signer,
      actor: () => actorFor(this.signer.currentCallContext()?.onBehalfOf.sub),
      resolveVerificationKey: resolveDdoVerificationKey
    })
  }

  async preflightDdoSigning(address: string, signal?: AbortSignal): Promise<void> {
    const { tokenSource } = this.ddoSigner()
    tokenSource.preferAddress(address)
    const { signing } = await tokenSource.check(signal)
    if (!signing) throw new Error('The wallet grant names no DDO signing key')
    await assertDdoSigningKey(signing.did, signing.keyId)
  }

  async onModuleDestroy() {
    await this.signingWallet?.tokenSource.revoke(AbortSignal.timeout(5000)).catch(() => undefined)
  }

  private readonly tokens = new Map<string, Promise<PaymentToken>>()

  constructor(
    @Inject(GATEWAY_CONFIG) private readonly config: GatewayConfig,
    @Inject(WALLET_SIGNER) private readonly signer: SignerClient & WalletSigner,
    @Inject(WALTID) private readonly waltid: WaltIdService,
    @Inject(SECRET_REGISTRY) private readonly registry: SecretRegistry,
    @Inject(LOGGER) private readonly logger: Logger
  ) {}

  /**
   * Sets the signer's call context for the caller's async flow (synchronously, before the
   * first await, so it carries into the caller's continuation) and returns the instance.
   */
  get(onBehalfOf?: { sub: string; username: string; requestId: string; signal?: AbortSignal }): Promise<Nautilus> {
    if (onBehalfOf)
      this.signer.setCallContext({
        requestId: onBehalfOf.requestId,
        signal: onBehalfOf.signal,
        onBehalfOf: { sub: onBehalfOf.sub, username: onBehalfOf.username }
      })
    this.instance ??= this.create().catch((error) => {
      this.instance = undefined
      throw error
    })
    return this.instance
  }

  credentialProvider() {
    return this.waltid.credentialProvider()
  }

  walletAddress(): Promise<string> {
    return this.signer.getAddress()
  }

  get provider(): Provider {
    if (!this.signer.provider) throw new Error('the wallet signer has no provider')
    return this.signer.provider
  }

  /** Budgetary estimate before the node supplies signed order calldata and the SDK selects its settlement path. */
  async estimateFreeOrderGas(): Promise<string> {
    // Each of the two inputs can need dispense + startOrder. An atomic order or on-chain
    // reuse costs one transaction instead, while reusing an existing hash needs none.
    const transactions = 4n
    const gasPerTransaction = 300_000n
    const fees = await this.provider.getFeeData()
    const price = fees.maxFeePerGas ?? fees.gasPrice
    if (price === null) throw new Error('RPC returned no gas price for the free input order estimate')

    let perTransaction = gasPerTransaction * price
    // OP Stack also charges for L1 data and can charge an operator fee. Ask the
    // predeploy at current rates, allowing 2 KiB for each unsigned order transaction.
    const opStack = [10, 8453, 84532, 11155420].includes(this.config.CHAIN_ID)
    if (opStack) {
      const oracle = new Contract('0x420000000000000000000000000000000000000F', [
        'function getL1FeeUpperBound(uint256) view returns (uint256)',
        'function getOperatorFee(uint256) view returns (uint256)'
      ], this.provider)
      const [dataFee, operatorFee] = await Promise.all([
        oracle.getL1FeeUpperBound(2048) as Promise<bigint>,
        oracle.getOperatorFee(gasPerTransaction) as Promise<bigint>
      ])
      perTransaction += dataFee + operatorFee
    }
    const estimate = transactions * perTransaction
    return opStack ? `${formatEther(estimate)} ETH` : `${estimate} wei (native currency)`
  }

  /** The ERC20 that spend limits are counted in (`PAYMENT_TOKEN`). */
  paymentToken(): Promise<PaymentToken> {
    const address = this.config.PAYMENT_TOKEN
    if (!address) return Promise.reject(new Error('PAYMENT_TOKEN is not configured: paid operations are disabled'))
    return this.token(address)
  }

  token(address: string): Promise<PaymentToken> {
    const key = address.toLowerCase()
    let entry = this.tokens.get(key)
    if (!entry) {
      const contract = new Contract(address, ERC20, this.provider)
      entry = (async () => {
        const decimals = Number(await contract.decimals())
        const symbol = await (contract.symbol() as Promise<string>).catch(() => 'tokens')
        return { address: getAddress(address), decimals, symbol }
      })().catch((error) => {
        this.tokens.delete(key)
        throw error
      })
      this.tokens.set(key, entry)
    }
    return entry
  }

  /** `MAX_PER_ORDER` in the payment token's smallest unit. */
  async maxPerOrder(): Promise<bigint> {
    const token = await this.paymentToken()
    return parseUnits(this.config.MAX_PER_ORDER, token.decimals)
  }

  async formatAmount(amount: bigint | string, token?: PaymentToken): Promise<string> {
    const resolved = token ?? (await this.paymentToken())
    return `${formatUnits(BigInt(amount), resolved.decimals)} ${resolved.symbol}`
  }

  /**
   * The instance-wide default for provider fees: refuse them all. A fee is paid only by a job
   * executor that passes its own `confirmProviderFees`, which checks the token and runs the
   * job's spend check (confirmed estimate and daily caps), cumulatively with what else the
   * job pays. A call that forgets to is refused rather than paying outside the caps.
   */
  private refuseProviderFees(fees: ProviderFeeQuote[]): boolean {
    this.logger.warn({ fees: fees.length }, 'nautilus: provider fee refused: no per-job spend check was given for this call')
    return false
  }

  /**
   * The token and per-order rule for an escrow payment: only in the payment token and within
   * MAX_PER_ORDER. Compute executors call it and then run the job's spend check.
   */
  async allowEscrowPayment(payment: EscrowPaymentQuote): Promise<boolean> {
    try {
      const token = await this.paymentToken()
      if (payment.token.toLowerCase() !== token.address.toLowerCase()) return false
      return payment.amount <= (await this.maxPerOrder())
    } catch {
      return false
    }
  }

  /** The instance-wide default for escrow: refused, like provider fees, unless the call checks it. */
  private refuseEscrowPayment(payment: EscrowPaymentQuote): boolean {
    this.logger.warn({ token: payment.token }, 'nautilus: escrow payment refused: no per-job spend check was given for this call')
    return false
  }

  private remoteStore(): RemoteStore {
    return createRemoteStore(this.config, this.registry)
  }

  /** nautilus's events are already redacted; the output guard runs over them once more. */
  private sink = (event: LogEvent) => {
    const { value } = guardOutput(event, this.registry)
    const { msg, level, ...fields } = value
    const pinoLevel = level === 'trace' || level === 'debug' || level === 'info' || level === 'warn' ? level : 'error'
    this.logger[pinoLevel]({ nautilus: fields }, msg)
  }

  private async create(): Promise<Nautilus> {
    const c = this.config
    const level = LEVELS[c.LOG_LEVEL]
    // Process-wide too: S3RemoteStore and ocean.js log through it. Redaction stays on
    // (no setDebug), and ocean.js's output is captured and redacted.
    Nautilus.configureLogging({ level, sink: this.sink, oceanjs: 'capture' })
    const logger = createLogger({ level, sink: this.sink })
    const config = nautilusConfig(c)
    const allowInsecureTransport = c.ALLOW_INSECURE_HTTP

    const credentials = this.credentialProvider()
    const verificationProvider = c.VERIFICATION_RPC_URL
      ? new JsonRpcProvider(c.VERIFICATION_RPC_URL, c.CHAIN_ID, { staticNetwork: true, cacheTimeout: -1 })
      : undefined

    return Nautilus.create(this.signer, {
      config,
      remoteStore: this.remoteStore(),
      ddoSigner: this.ddoSigner(),
      credentials,
      verificationProvider,
      confirmProviderFees: (fees) => this.refuseProviderFees(fees),
      confirmEscrowPayment: (payment) => this.refuseEscrowPayment(payment),
      logger,
      allowInsecureTransport
    })
  }
}
