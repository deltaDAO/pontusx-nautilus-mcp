import { Contract, getAddress, type Provider } from 'ethers'
import type { ChainView } from '../../libs/tx-policy/index.js'

const FACTORY_ABI = [
  'function erc721List(address) view returns (address)',
  'function erc20List(address) view returns (bool)'
]

/**
 * Asks the ERC721Factory whether it created a contract. Positive answers are cached for
 * the life of the process (a factory never forgets a contract); negative ones are not, so
 * a just-published datatoken is recognised on the next call.
 */
export class FactoryChainView implements ChainView {
  private readonly factory: Contract
  private readonly nfts = new Set<string>()
  private readonly datatokens = new Set<string>()

  constructor(provider: Provider, factoryAddress: string) {
    this.factory = new Contract(factoryAddress, FACTORY_ABI, provider)
  }

  async isFactoryNft(address: string): Promise<boolean> {
    const key = getAddress(address)
    if (this.nfts.has(key)) return true
    const listed = (await this.factory.erc721List(key)) as string
    const known = getAddress(listed) === key
    if (known) this.nfts.add(key)
    return known
  }

  async isFactoryDatatoken(address: string): Promise<boolean> {
    const key = getAddress(address)
    if (this.datatokens.has(key)) return true
    const known = (await this.factory.erc20List(key)) as boolean
    if (known) this.datatokens.add(key)
    return known
  }
}
