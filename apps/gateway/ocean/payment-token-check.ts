import { createRequire } from 'node:module'
import { Contract, type ContractRunner, getAddress, Interface, isAddress, isError, ZeroAddress } from 'ethers'

const require = createRequire(import.meta.url)

type AddressBook = Record<string, Record<string, unknown> & { chainId: number }>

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
  const book = require('@oceanprotocol/contracts/addresses/address.json') as AddressBook
  const chain = Object.values(book).find((entry) => entry.chainId === chainId)
  if (same(chain?.FixedPrice, exchange)) return undefined
  const chainEnterprise = same(chain?.FixedPriceEnterprise, exchange)
  let collector = chainEnterprise && typeof chain?.EnterpriseFeeCollector === 'string' ? chain.EnterpriseFeeCollector : undefined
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
