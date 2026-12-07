import { ConfigHelper, getOceanArtifactsAddressesByChainId } from '@oceanprotocol/lib'
import { Contract, type ContractRunner, getAddress, Interface, isAddress, isError, ZeroAddress } from 'ethers'

const EXCHANGE = new Interface(['function enterpriseFeeCollector() view returns (address)'])
const COLLECTOR = ['function isTokenAllowed(address) view returns (bool)']

const same = (a: unknown, b: string) => typeof a === 'string' && isAddress(a) && getAddress(a) === getAddress(b)

/**
 * Why new fixed-rate pricing in `token` on `exchange` would not sell, or undefined when it
 * would: nautilus's publish check, run before the human confirms. A `FixedPriceEnterprise`
 * sells only for base tokens its `EnterpriseFeeCollector` allows; the plain `FixedPrice` is
 * not checked.
 */
export async function paymentTokenRefusal(
  runner: ContractRunner & { call: NonNullable<ContractRunner['call']> },
  chainId: number,
  exchange: string,
  token: string
): Promise<string | undefined> {
  const chain = getOceanArtifactsAddressesByChainId(chainId) as Record<string, unknown> | null
  const plain = new ConfigHelper().getConfig(chainId)?.fixedRateExchangeAddress
  if (same(plain, exchange)) return undefined
  // Nautilus trusts the enterprise entries only when they belong to the same deployment
  // as ConfigHelper's plain exchange.
  const chainEnterprise = !!plain && same(chain?.FixedPrice, plain) && same(chain?.FixedPriceEnterprise, exchange)
  let collector = chainEnterprise && isAddress(chain?.EnterpriseFeeCollector) ? chain.EnterpriseFeeCollector : undefined
  if (!collector) {
    try {
      const result = await runner.call({ to: exchange, data: EXCHANGE.encodeFunctionData('enterpriseFeeCollector') })
      const [read] = EXCHANGE.decodeFunctionResult('enterpriseFeeCollector', result) as unknown as [string]
      collector = read === ZeroAddress ? undefined : read
    } catch (error) {
      if (!isError(error, 'CALL_EXCEPTION') && !isError(error, 'BAD_DATA')) throw error
    }
  }
  if (!collector)
    return chainEnterprise ? `the fixed-rate exchange ${exchange} names no EnterpriseFeeCollector, so PAYMENT_TOKEN cannot be checked` : undefined
  const allowed = (await new Contract(collector, COLLECTOR, runner).isTokenAllowed(token)) as boolean
  return allowed
    ? undefined
    : `PAYMENT_TOKEN ${token} is not allowed by the EnterpriseFeeCollector (${collector}) of the fixed-rate exchange ${exchange}: buyers could not purchase. Choose a PAYMENT_TOKEN it allows.`
}
