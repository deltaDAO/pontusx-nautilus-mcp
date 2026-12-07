import { getPricingInfo, type Nautilus } from '@deltadao/nautilus'
import { Contract } from 'ethers'
import { OceanToolError } from './ocean-helpers.js'

/** completePublish reuses the NFT's datatoken and checks its pricing against the service. */
export async function publishExchange(nautilus: Nautilus, resumeNft?: string): Promise<string> {
  const config = nautilus.getOceanConfig()
  if (resumeNft) {
    const signer = nautilus.getSigner()
    const nft = new Contract(resumeNft, ['function getTokensList() view returns (address[])'], signer)
    const tokens: string[] = await nft.getTokensList()
    // The gateway publishes one service. Nautilus cannot match multiple tokens to it.
    if (tokens.length > 1) throw new OceanToolError('cannot resume a single-service publication with multiple datatokens')
    if (tokens.length) {
      const pricing = await getPricingInfo(signer, tokens[0], config)
      if (pricing.schema === 'fixed' && pricing.exchangeAddress) return pricing.exchangeAddress
    }
  }
  if (!config.fixedRateExchangeAddress) throw new OceanToolError('the chain config has no fixed-rate exchange')
  return config.fixedRateExchangeAddress
}
