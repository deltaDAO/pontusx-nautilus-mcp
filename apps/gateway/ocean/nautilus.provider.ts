import { Inject, Injectable } from '@nestjs/common'
import {
  createLogger,
  type EscrowPaymentQuote,
  IpfsRemoteStore,
  type LogEvent,
  type LoggingLevel,
  Nautilus,
  type ProviderFeeQuote,
  type RemoteStore,
  S3RemoteStore
} from '@deltadao/nautilus'
import { Contract, formatUnits, getAddress, JsonRpcProvider, parseUnits, type Provider } from 'ethers'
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
import type { SignerClient } from '../signer/signer-client.js'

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
 * The wallet's one nautilus instance, built once in two steps (the credential provider
 * needs a node client, which only an instance has), like `examples/identity.ts`.
 */
@Injectable()
export class NautilusService implements NautilusProvider {
  private instance?: Promise<Nautilus>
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
  get(onBehalfOf?: { sub: string; username: string; requestId: string }): Promise<Nautilus> {
    if (onBehalfOf)
      this.signer.setCallContext({
        requestId: onBehalfOf.requestId,
        onBehalfOf: { sub: onBehalfOf.sub, username: onBehalfOf.username }
      })
    this.instance ??= this.create().catch((error) => {
      this.instance = undefined
      throw error
    })
    return this.instance
  }

  walletAddress(): Promise<string> {
    return this.signer.getAddress()
  }

  get provider(): Provider {
    if (!this.signer.provider) throw new Error('the wallet signer has no provider')
    return this.signer.provider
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
    const c = this.config
    if (c.REMOTE_STORE === 's3') {
      for (const value of [c.S3_WRITE_SECRET_ACCESS_KEY, c.S3_READ_SECRET_ACCESS_KEY]) this.registry.register(value)
      return new S3RemoteStore({
        endpoint: c.S3_ENDPOINT as string,
        region: c.S3_REGION,
        bucket: c.S3_BUCKET as string,
        prefix: 'ddo/',
        forcePathStyle: c.S3_FORCE_PATH_STYLE,
        writeCredentials: {
          accessKeyId: c.S3_WRITE_ACCESS_KEY_ID as string,
          secretAccessKey: c.S3_WRITE_SECRET_ACCESS_KEY as string
        },
        readCredentials: {
          accessKeyId: c.S3_READ_ACCESS_KEY_ID as string,
          secretAccessKey: c.S3_READ_SECRET_ACCESS_KEY as string
        },
        allowInsecureTransport: c.ALLOW_INSECURE_HTTP
      })
    }
    return new IpfsRemoteStore({ uploadUrl: c.IPFS_UPLOAD_URL as string, allowInsecureTransport: c.ALLOW_INSECURE_HTTP })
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
    const config = { chainId: c.CHAIN_ID, nodeUri: c.RPC_URL, oceanNodeUri: c.OCEAN_NODE_URL }
    const allowInsecureTransport = c.ALLOW_INSECURE_HTTP

    const bootstrap = await Nautilus.create(this.signer, { config, logger, allowInsecureTransport })
    const credentials = this.waltid.credentialProvider(bootstrap.getNodeClient())
    const verificationProvider = c.VERIFICATION_RPC_URL
      ? new JsonRpcProvider(c.VERIFICATION_RPC_URL, c.CHAIN_ID, { staticNetwork: true, cacheTimeout: -1 })
      : undefined

    return Nautilus.create(this.signer, {
      config,
      remoteStore: this.remoteStore(),
      credentials,
      verificationProvider,
      confirmProviderFees: (fees) => this.refuseProviderFees(fees),
      confirmEscrowPayment: (payment) => this.refuseEscrowPayment(payment),
      logger,
      allowInsecureTransport
    })
  }
}
