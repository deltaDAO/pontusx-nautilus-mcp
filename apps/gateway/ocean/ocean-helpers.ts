import type { AssetV5 } from '@oceanprotocol/ddo-js'
import {
  EscrowPaymentNotAllowedError,
  getDatatokenForService,
  PolicySessionResolver,
  getOrderPrice,
  getPricingInfo,
  getService,
  getServiceByType,
  getServices,
  type Nautilus,
  type PricingConfigWithoutOwner
} from '@deltadao/nautilus'
import { getAddress, isAddress, parseUnits, ZeroAddress } from 'ethers'
import { chargedProviderFee, chargedPublishMarketFee, FeeTokenError, inPaymentToken } from './fees.js'
import type { NautilusService, PaymentToken } from './nautilus.provider.js'

export class OceanToolError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'OceanToolError'
  }
}

/**
 * New fixed-rate pricing in PAYMENT_TOKEN on the exchange of nautilus's chain config, by
 * default the chain's `FixedPriceEnterprise`.
 */
export function fixedRatePricing(
  chainConfig: { fixedRateExchangeAddress?: string },
  token: Pick<PaymentToken, 'address' | 'decimals'>,
  price: string
): PricingConfigWithoutOwner {
  const fixedRateAddress = chainConfig.fixedRateExchangeAddress
  if (!fixedRateAddress) throw new OceanToolError('the chain config has no fixed-rate exchange')
  return {
    type: 'fixed',
    freCreationParams: {
      fixedRateAddress,
      baseTokenAddress: token.address,
      baseTokenDecimals: token.decimals,
      datatokenDecimals: 18,
      fixedRate: price,
      marketFee: '0',
      marketFeeCollector: ZeroAddress
    }
  }
}

/**
 * A short message for a nautilus or node error. Messages can quote node or DDO text, so
 * they are cut to one line; the core's output guard redacts what is left.
 */
export function concise(action: string, error: unknown): Error {
  if (error instanceof OceanToolError) return error
  if (error instanceof EscrowPaymentNotAllowedError && error.reason === 'escrow-address') {
    const quoted = (error.payment as { escrowAddress?: unknown } | undefined)?.escrowAddress
    const address = typeof quoted === 'string' && isAddress(quoted) ? getAddress(quoted) : '(invalid address)'
    return new OceanToolError(
      `${action} failed: the node quoted escrow contract ${address}, which the gateway does not fund. ` +
        "Set ESCROW_ADDRESS to the escrow the node quotes, or leave it empty for the chain's defaults. Nothing was spent."
    )
  }
  const e = error as { name?: string; message?: string; opId?: string }
  const full = String(e?.message ?? error)
    .replace(/\s+/g, ' ')
    .trim()
  // nautilus's pricing refusals explain what to change; keep them whole up to a larger cap.
  const explained = /has no usable pricing|EnterpriseFeeCollector|Nothing was (sent|spent)\./.test(full)
  const message = full.slice(0, explained ? 900 : 300)
  const name = e?.name && e.name !== 'Error' ? `${e.name}: ` : ''
  const opId = e?.opId ? ` (opId ${e.opId})` : ''
  return new OceanToolError(`${action} failed: ${name}${message}${opId}`)
}

/** Strips trailing slashes and lower-cases scheme and host, for comparing node URLs. */
export function normaliseUrl(url: string): string {
  try {
    const parsed = new URL(url)
    return `${parsed.protocol}//${parsed.host}${parsed.pathname.replace(/\/+$/, '')}`.toLowerCase()
  } catch {
    return url.replace(/\/+$/, '').toLowerCase()
  }
}

/** A path relative to the Nextcloud publish folder: no absolute paths, `..`, backslashes or control characters. */
export function checkRelativePath(path: string): string {
  const trimmed = path.trim()
  if (!trimmed || trimmed.startsWith('/') || trimmed.includes('\\') || /[\u0000-\u001f]/.test(trimmed))
    throw new OceanToolError('nextcloudPath must be a path relative to the publish folder')
  if (trimmed.split('/').some((segment) => segment === '..' || segment === '.'))
    throw new OceanToolError('nextcloudPath must not contain . or .. segments')
  return trimmed
}

/** A file name for the inbox: no path, no control or reserved characters, at most 120 characters. */
export function safeFileName(name: string, fallback: string): string {
  const cleaned = name
    .normalize('NFC')
    .replace(/[\u0000-\u001f\u007f/\\:*?"<>|]/g, '_')
    .replace(/^\.+/, '')
    .trim()
    .slice(0, 120)
  return cleaned || fallback
}

/** The file name from a `Content-Disposition` header, if any. */
export function dispositionFileName(header: string | null): string | undefined {
  if (!header) return undefined
  const star = /filename\*\s*=\s*(?:UTF-8|utf-8)''([^;]+)/.exec(header)
  if (star) {
    try {
      return decodeURIComponent(star[1].trim())
    } catch {
      // fall through
    }
  }
  const plain = /filename\s*=\s*"?([^";]+)"?/.exec(header)
  return plain?.[1].trim()
}

/** Turns an async iterable of chunks into a web ReadableStream for `deliverToInbox`. */
export function toReadableStream(source: AsyncIterable<Uint8Array>): ReadableStream<Uint8Array> {
  const iterator = source[Symbol.asyncIterator]()
  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      const { value, done } = await iterator.next()
      if (done) controller.close()
      else controller.enqueue(value)
    },
    async cancel() {
      await iterator.return?.()
    }
  })
}

export interface ServicePrice {
  serviceId: string
  serviceType: string
  serviceName?: string
  serviceEndpoint?: string
  datatoken?: string
  schema: 'fixed' | 'free' | 'none'
  /** The exchange price (its own fees included), in the payment token's smallest unit; 0 when free. */
  price: bigint
  /** The datatoken's publish-market fee, charged on every order (free ones too); same unit. */
  publishMarketFee: bigint
  /** `price + publishMarketFee`: what ordering costs before the node's provider fee. */
  amount: bigint
  token?: PaymentToken
  /** Human readable, e.g. `1.5 EURAU`. */
  display: string
}

/**
 * Resolves a service of `asset` (by id, else the first of `type`) and what ordering it
 * costs before the provider fee: the exchange price plus the publish-market fee, in
 * PAYMENT_TOKEN's smallest unit. Refuses a price or fee in another token, because the spend
 * caps are counted in PAYMENT_TOKEN.
 */
export async function priceService(
  provider: NautilusService,
  nautilus: Nautilus,
  asset: unknown,
  serviceId: string | undefined,
  type: 'access' | 'compute' | undefined
): Promise<ServicePrice> {
  const service = serviceId ? getService(asset, serviceId) : type ? getServiceByType(asset, type) : getServices(asset)[0]
  if (!service) throw new OceanToolError(serviceId ? `the asset has no service ${serviceId}` : `the asset has no ${type} service`)
  if (type && service.type !== type) throw new OceanToolError(`service ${service.id} is a ${service.type} service, not ${type}`)
  const base = {
    serviceId: service.id,
    serviceType: service.type,
    serviceName: typeof service.name === 'string' ? service.name : undefined,
    serviceEndpoint: service.serviceEndpoint
  }
  const datatoken = getDatatokenForService(asset, service.id) ?? service.datatokenAddress
  if (!datatoken) throw new OceanToolError(`service ${service.id} has no datatoken`)

  const signer = nautilus.getSigner()
  const config = nautilus.getOceanConfig()
  const pricing = await getPricingInfo(signer, datatoken, config)
  if (pricing.schema === 'none') throw new OceanToolError(`service ${service.id} is not priced and cannot be ordered`)

  const publishCharge = feeOrRefuse(() => chargedPublishMarketFee(pricing.publishMarketFee))
  if (pricing.schema === 'free' && !publishCharge)
    return { ...base, datatoken, schema: 'free', price: 0n, publishMarketFee: 0n, amount: 0n, display: 'free' }

  const token = await provider.paymentToken()
  const publishMarketFee = feeOrRefuse(() => inPaymentToken('publish-market fee', publishCharge, token.address))
  let price = 0n
  if (pricing.schema === 'fixed') {
    if (pricing.baseTokenAddress?.toLowerCase() !== token.address.toLowerCase())
      throw new OceanToolError(`service ${service.id} is priced in ${pricing.baseTokenAddress}, not in the configured PAYMENT_TOKEN`)
    const quoted = await getOrderPrice(signer, pricing, config)
    price = parseUnits(quoted.total, pricing.baseTokenDecimals ?? token.decimals)
  }
  const amount = price + publishMarketFee
  return {
    ...base,
    datatoken,
    schema: pricing.schema,
    price,
    publishMarketFee,
    amount,
    token,
    display: await provider.formatAmount(amount, token)
  }
}

export function assertFreeComputeServices(dataset: ServicePrice, algorithm: ServicePrice): void {
  if ([dataset, algorithm].some((service) => service.schema !== 'free' || service.amount !== 0n))
    throw new OceanToolError('free compute requires free dataset and algorithm services with zero order fees')
}

function feeOrRefuse<T>(read: () => T): T {
  try {
    return read()
  } catch (error) {
    if (error instanceof FeeTokenError) throw new OceanToolError(error.message)
    throw error
  }
}

/**
 * The provider fee the service's node quotes for a download now, in PAYMENT_TOKEN's smallest
 * unit (0 when it charges none). Asks the same node `access()` will order through (the
 * service's endpoint), with the wallet as consumer. Refuses a fee in another token.
 */
export async function quoteAccessProviderFee(
  provider: Pick<NautilusService, 'paymentToken' | 'credentialProvider'>,
  nautilus: Nautilus,
  asset: AssetV5,
  price: Pick<ServicePrice, 'serviceId' | 'serviceEndpoint'>
): Promise<bigint> {
  const root = nautilus.getNodeClient()
  const node = price.serviceEndpoint ? root.forEndpoint(price.serviceEndpoint) : root
  const consumerAddress = await nautilus.getSigner().getAddress()
  // The service node verifies a native SSI session before returning even a zero-fee quote.
  const resolver = new PolicySessionResolver({ credentials: provider.credentialProvider() })
  const session = await resolver.resolveSession({ node, asset, serviceId: price.serviceId, consumerAddress })
  const initialized = await node.initialize(asset.id, price.serviceId, {
    consumerAddress,
    ...(session?.protocol === 'ssi' ? { policyServer: session.payload } : {})
  })
  const charge = feeOrRefuse(() => chargedProviderFee(initialized?.providerFee as never))
  if (!charge) return 0n
  const token = await provider.paymentToken()
  return feeOrRefuse(() => inPaymentToken('provider fee', charge, token.address))
}

/** Refuses a service whose `serviceEndpoint` is not one of TRUSTED_NODES. */
export function assertTrustedEndpoint(endpoint: string | undefined, trustedNodes: readonly string[], what = 'the service'): void {
  if (!endpoint) throw new OceanToolError(`${what} names no serviceEndpoint; refused`)
  const node = normaliseUrl(endpoint)
  if (!/^https?:\/\//.test(node) || !trustedNodes.some((trusted) => normaliseUrl(trusted) === node))
    throw new OceanToolError(`${what} is served by ${endpoint}, which is not in TRUSTED_NODES; refused`)
}

/** Aquarius nodes return grouped DDOs or Elasticsearch hits containing the DDO as _source. */
export function searchDocuments(response: unknown): unknown[] {
  if (Array.isArray(response)) {
    return response.flatMap((group: unknown) => {
      if (!group || typeof group !== 'object' || !('results' in group) || !Array.isArray(group.results))
        throw new OceanToolError('search: unexpected Aquarius result group')
      return group.results
    })
  }
  if (response && typeof response === 'object' && 'hits' in response) {
    const hits = response.hits
    if (hits && typeof hits === 'object' && 'hits' in hits && Array.isArray(hits.hits))
      return hits.hits.map((hit) => hit?._source)
  }
  throw new OceanToolError('search: unexpected Aquarius response')
}
