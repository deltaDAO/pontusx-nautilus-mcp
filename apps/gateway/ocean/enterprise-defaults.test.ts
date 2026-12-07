import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { createRequire } from 'node:module'
import { dirname, join } from 'node:path'
import { describe, it } from 'node:test'
import { pathToFileURL } from 'node:url'
import { EscrowPaymentNotAllowedError, getOceanConfig, Nautilus } from '@deltadao/nautilus'
import { AbiCoder, getAddress, Interface, makeError } from 'ethers'
import pino from 'pino'
import { ESCROWS_2_10_0 } from '../../../libs/config/index.js'
import { SecretRegistry } from '../../../libs/secrets/index.js'
import { loadPolicy } from '../../signer/policy-loader.js'
import type { GatewayConfig } from '../contracts.js'
import { NautilusService, nautilusConfig, type PaymentToken } from './nautilus.provider.js'
import { concise } from './ocean-helpers.js'
import { OceanExecutors } from './ocean.executors.js'
import type { PublishInput } from './ocean.schemas.js'
import { paymentTokenRefusal } from './payment-token-check.js'

const require = createRequire(import.meta.url)
const book = require('@oceanprotocol/contracts/addresses/address.json') as Record<string, Record<string, unknown>>

const OP_SEPOLIA = 11155420
const opSepolia = Object.values(book).find((entry) => entry.chainId === OP_SEPOLIA)!
const at = (key: string) => getAddress(opSepolia[key] as string)
const FIXED_PRICE_ENTERPRISE = at('FixedPriceEnterprise')
const FIXED_PRICE = at('FixedPrice')
const COLLECTOR = at('EnterpriseFeeCollector')
// The Escrow v1 EnterpriseEscrow (contracts 2.x) pontusx-node on OP Sepolia quotes.
const V1_ENTERPRISE_ESCROW = '0xfa48673a7C36A2A768f89AC1ee8C355D5c367B02'
const DEV_EURAU: PaymentToken = { address: '0xD35141583f374d401fee1BFdDc35910E1D33a588', decimals: 6, symbol: 'devEURAU' }

const gatewayConfig = {
  CHAIN_ID: OP_SEPOLIA, RPC_URL: 'http://127.0.0.1:9', OCEAN_NODE_URL: 'https://node.example',
  IPFS_UPLOAD_URL: 'https://store.example', PONTUSX_WALLET_URL: 'https://wallet.example', LOG_LEVEL: 'fatal',
  PONTUSX_ACCESS_KEY: 'pxk_a2b3c4d5e6f7g2h3_' + 'T'.repeat(43) + '3vWpsC'
} as GatewayConfig

/** The gateway's real nautilus instance, built through NautilusService. */
async function gatewayNautilus() {
  const signer = {
    provider: { getNetwork: async () => ({ chainId: OP_SEPOLIA }) },
    getAddress: async () => '0x' + '5'.repeat(40),
    setCallContext() {}, currentCallContext: () => undefined
  }
  const service = new NautilusService(gatewayConfig, signer as never, { credentialProvider: () => undefined } as never,
    new SecretRegistry(), pino({ enabled: false }))
  return service.get()
}

describe('enterprise contracts by default', () => {
  it('passes nautilus no exchange, dispenser or escrow of its own', () => {
    assert.deepEqual(nautilusConfig(gatewayConfig), { chainId: OP_SEPOLIA, nodeUri: gatewayConfig.RPC_URL, oceanNodeUri: gatewayConfig.OCEAN_NODE_URL })
    assert.equal(nautilusConfig({ ...gatewayConfig, ESCROW_ADDRESS: V1_ENTERPRISE_ESCROW }).escrow, V1_ENTERPRISE_ESCROW)
  })

  it('NautilusService creates nautilus with FixedPriceEnterprise, the Router and the dispenser', async (t) => {
    const create = t.mock.method(Nautilus, 'create')
    const nautilus = await gatewayNautilus()
    assert.deepEqual(create.mock.calls[0].arguments[1]?.config, nautilusConfig(gatewayConfig))
    const config = nautilus.getOceanConfig()
    assert.notEqual(FIXED_PRICE_ENTERPRISE, FIXED_PRICE)
    assert.equal(getAddress(config.fixedRateExchangeAddress!), FIXED_PRICE_ENTERPRISE)
    assert.equal(getAddress(config.dispenserAddress!), at('Dispenser'))
    assert.equal(getAddress(config.routerFactoryAddress!), at('Router'))
    assert.equal(getAddress(getOceanConfig(OP_SEPOLIA)!.fixedRateExchangeAddress!), FIXED_PRICE_ENTERPRISE)
  })

  it('publish prices new services on FixedPriceEnterprise in the payment token', async () => {
    const nautilus = await gatewayNautilus()
    const provider = { paymentToken: async () => DEV_EURAU } as unknown as NautilusService
    const executors = new OceanExecutors(gatewayConfig, provider, undefined!, undefined!, undefined!, undefined!, undefined!, undefined!)
    const input = { pricing: { type: 'fixed', price: '2.5' } } as PublishInput
    const pricing = await executors['pricing'](nautilus, input)
    assert.equal(pricing.type, 'fixed')
    const params = pricing.freCreationParams
    assert.ok(params)
    assert.equal(getAddress(params.fixedRateAddress), FIXED_PRICE_ENTERPRISE)
    assert.equal(params.baseTokenAddress, DEV_EURAU.address)
    assert.equal(params.baseTokenDecimals, 6)
    assert.equal(params.fixedRate, '2.5')
  })
})

describe('signer escrows match the ones nautilus funds', async () => {
  // nautilus's own rule, which the package entry point does not export.
  const entry = require.resolve('@deltadao/nautilus')
  const { acceptedEscrows, resolveEscrowPin } = (await import(pathToFileURL(join(dirname(entry), 'compute/escrow.js')).href)) as {
    resolveEscrowPin(chainId: number, explicit?: string): unknown
    acceptedEscrows(pin: unknown): { address: string }[]
  }

  for (const chainId of Object.keys(ESCROWS_2_10_0).map(Number)) {
    it(`chain ${chainId}: only the escrows nautilus funds are fundable, and a pin stays exclusive`, () => {
      const accepted = acceptedEscrows(resolveEscrowPin(chainId)).map((e) => getAddress(e.address))
      assert.ok(accepted.length > 0)
      const policy = loadPolicy(chainId)
      const fundable = [...policy.escrows, ...(policy.legacyEscrows ?? [])].map((a) => getAddress(a))
      assert.deepEqual(new Set(fundable), new Set(accepted))

      const pinned = loadPolicy(chainId, undefined, accepted[0])
      assert.deepEqual([...pinned.escrows, ...(pinned.legacyEscrows ?? [])].map((a) => getAddress(a)), [accepted[0]])
    })
  }
})

describe('paymentTokenRefusal', () => {
  const exchange = new Interface(['function enterpriseFeeCollector() view returns (address)'])
  const runner = (allowed: boolean, collector?: string) => {
    const calls: string[] = []
    return {
      calls,
      call: async (tx: { to?: unknown; data?: unknown }) => {
        calls.push(String(tx.to))
        if (String(tx.data).startsWith(exchange.getFunction('enterpriseFeeCollector')!.selector)) {
          if (!collector) throw makeError('execution reverted', 'CALL_EXCEPTION')
          return AbiCoder.defaultAbiCoder().encode(['address'], [collector])
        }
        return AbiCoder.defaultAbiCoder().encode(['bool'], [allowed])
      }
    }
  }

  it("asks the chain's EnterpriseFeeCollector about FixedPriceEnterprise", async () => {
    const allowed = runner(true)
    assert.equal(await paymentTokenRefusal(allowed as never, OP_SEPOLIA, FIXED_PRICE_ENTERPRISE, DEV_EURAU.address), undefined)
    assert.deepEqual(allowed.calls, [COLLECTOR])
    const refused = await paymentTokenRefusal(runner(false) as never, OP_SEPOLIA, FIXED_PRICE_ENTERPRISE, DEV_EURAU.address)
    assert.match(refused ?? '', /PAYMENT_TOKEN .* is not allowed by the EnterpriseFeeCollector/)
  })

  it('checks the collector in ADDRESS_FILE for the same enterprise exchange', async (t) => {
    const dir = mkdtempSync(join(tmpdir(), 'ocean-addresses-'))
    const saved = process.env.ADDRESS_FILE
    t.after(() => {
      if (saved === undefined) delete process.env.ADDRESS_FILE
      else process.env.ADDRESS_FILE = saved
      rmSync(dir, { recursive: true, force: true })
    })
    const customCollector = '0x' + '8'.repeat(40)
    process.env.ADDRESS_FILE = join(dir, 'addresses.json')
    writeFileSync(process.env.ADDRESS_FILE, JSON.stringify({
      optimism_sepolia: { ...opSepolia, EnterpriseFeeCollector: customCollector }
    }))
    const refused = runner(false)
    const reason = await paymentTokenRefusal(refused as never, OP_SEPOLIA, FIXED_PRICE_ENTERPRISE, DEV_EURAU.address)
    assert.deepEqual(refused.calls, [customCollector])
    assert.match(reason ?? '', /not allowed/)
  })

  it('does not check the plain FixedPrice, nor an exchange without a collector', async () => {
    const plain = runner(false)
    assert.equal(await paymentTokenRefusal(plain as never, OP_SEPOLIA, FIXED_PRICE, DEV_EURAU.address), undefined)
    assert.deepEqual(plain.calls, [])
    const other = '0x' + '7'.repeat(40)
    assert.equal(await paymentTokenRefusal(runner(false) as never, OP_SEPOLIA, other, DEV_EURAU.address), undefined)
    const own = await paymentTokenRefusal(runner(false, '0x' + '8'.repeat(40)) as never, OP_SEPOLIA, other, DEV_EURAU.address)
    assert.match(own ?? '', /not allowed/)
  })
})

describe('concise', () => {
  it('names ESCROW_ADDRESS for an escrow the gateway does not fund', () => {
    const error = new EscrowPaymentNotAllowedError({ escrowAddress: '0x' + '9'.repeat(40) } as never, 'escrow-address', 'long detail')
    const message = concise('starting the compute job', error).message
    assert.match(message, /quoted escrow contract 0x9{40}, which the gateway does not fund/)
    assert.match(message, /ESCROW_ADDRESS/)
    assert.match(message, /Nothing was spent\.$/)
    assert.doesNotMatch(message, /config\.escrow/)
  })

  it('keeps operator guidance on one bounded line for a malformed escrow quote', () => {
    const escrowAddress = '0x1234\n' + 'untrusted'.repeat(500)
    const error = new EscrowPaymentNotAllowedError({ escrowAddress } as never, 'escrow-address', 'long detail')
    const message = concise('starting the compute job', error).message
    assert.match(message, /quoted escrow contract \(invalid address\)/)
    assert.doesNotMatch(message, /[\r\n]|untrusted/)
    assert.ok(message.length < 300)
    assert.match(message, /ESCROW_ADDRESS.*Nothing was spent\.$/)
  })

  it("keeps nautilus's pricing refusals whole", () => {
    const text = `Datatoken 0x1 has no usable pricing. ${'x'.repeat(400)} Nothing was sent.`
    assert.ok(concise('pricing', new Error(text)).message.endsWith('Nothing was sent.'))
    assert.equal(concise('other', new Error('y'.repeat(500))).message.length, 'other failed: '.length + 300)
  })
})
