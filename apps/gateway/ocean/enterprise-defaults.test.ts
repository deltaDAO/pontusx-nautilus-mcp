import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { describe, it } from 'node:test'
import { getOceanConfig, Nautilus } from '@deltadao/nautilus'
import { getAddress, JsonRpcProvider, Wallet } from 'ethers'
import { loadPolicy } from '../../signer/policy-loader.js'
import { fixedRatePricing } from './ocean-helpers.js'
import { nautilusConfig } from './nautilus.provider.js'

const require = createRequire(import.meta.url)
const book = require('@oceanprotocol/contracts/addresses/address.json') as Record<string, Record<string, unknown>>

const OP_SEPOLIA = 11155420
const opSepolia = Object.values(book).find((entry) => entry.chainId === OP_SEPOLIA)!
const FIXED_PRICE_ENTERPRISE = getAddress(opSepolia.FixedPriceEnterprise as string)
const FIXED_PRICE = getAddress(opSepolia.FixedPrice as string)
const ENTERPRISE_ESCROW = getAddress(opSepolia.EnterpriseEscrow as string)
// The Escrow v1 EnterpriseEscrow (contracts 2.x) pontusx-node on OP Sepolia quotes.
const V1_ENTERPRISE_ESCROW = '0xfa48673a7C36A2A768f89AC1ee8C355D5c367B02'
const DEV_EURAU = { address: '0xD35141583f374d401fee1BFdDc35910E1D33a588', decimals: 6 }

const gateway = { CHAIN_ID: OP_SEPOLIA, RPC_URL: 'http://127.0.0.1:9', OCEAN_NODE_URL: 'https://node.example.org' }

describe('enterprise contracts by default', () => {
  it('passes nautilus no exchange, dispenser or escrow of its own', () => {
    const config = nautilusConfig(gateway)
    assert.deepEqual(config, { chainId: OP_SEPOLIA, nodeUri: gateway.RPC_URL, oceanNodeUri: gateway.OCEAN_NODE_URL })
    for (const key of ['fixedRateExchangeAddress', 'dispenserAddress', 'escrow', 'escrowAddress', 'routerFactoryAddress'])
      assert.equal(key in config, false, `${key} must come from nautilus's chain defaults`)
  })

  it('keeps an operator ESCROW_ADDRESS as the only escrow', () => {
    assert.equal(nautilusConfig({ ...gateway, ESCROW_ADDRESS: V1_ENTERPRISE_ESCROW }).escrow, V1_ENTERPRISE_ESCROW)
  })

  it("nautilus's OP Sepolia config names FixedPriceEnterprise, not the plain FixedPrice", () => {
    assert.notEqual(FIXED_PRICE_ENTERPRISE, FIXED_PRICE)
    assert.equal(getAddress(getOceanConfig(OP_SEPOLIA)!.fixedRateExchangeAddress!), FIXED_PRICE_ENTERPRISE)
  })

  it('the gateway instance keeps that default and the Router and dispenser', async () => {
    const provider = new JsonRpcProvider(gateway.RPC_URL, OP_SEPOLIA, { staticNetwork: true })
    const nautilus = await Nautilus.create(Wallet.createRandom().connect(provider), { config: nautilusConfig(gateway) })
    const config = nautilus.getOceanConfig()
    assert.equal(getAddress(config.fixedRateExchangeAddress!), FIXED_PRICE_ENTERPRISE)
    assert.equal(getAddress(config.dispenserAddress!), getAddress(opSepolia.Dispenser as string))
    assert.equal(getAddress(config.routerFactoryAddress!), getAddress(opSepolia.Router as string))
    provider.destroy()
  })

  it('prices new services on the config exchange (FixedPriceEnterprise) in the payment token', () => {
    const pricing = fixedRatePricing(getOceanConfig(OP_SEPOLIA)!, DEV_EURAU, '2.5')
    assert.equal(pricing.type, 'fixed')
    const params = pricing.freCreationParams
    assert.ok(params)
    assert.equal(getAddress(params.fixedRateAddress), FIXED_PRICE_ENTERPRISE)
    assert.equal(params.baseTokenAddress, DEV_EURAU.address)
    assert.equal(params.baseTokenDecimals, 6)
    assert.equal(params.fixedRate, '2.5')
  })

  it('refuses fixed pricing when the chain config has no exchange', () => {
    assert.throws(() => fixedRatePricing({}, DEV_EURAU, '1'), /no fixed-rate exchange/)
  })

  it('the signer allows the enterprise contracts nautilus uses by default', () => {
    const policy = loadPolicy(OP_SEPOLIA)
    assert.ok(policy.fixedRateExchanges.map((a) => getAddress(a)).includes(FIXED_PRICE_ENTERPRISE))
    assert.ok(policy.escrows.map((a) => getAddress(a)).includes(ENTERPRISE_ESCROW))
    assert.ok((policy.legacyEscrows ?? []).map((a) => getAddress(a)).includes(V1_ENTERPRISE_ESCROW))
  })
})
