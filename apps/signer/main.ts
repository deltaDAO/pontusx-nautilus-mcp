import 'reflect-metadata'
import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import type { NestApplicationOptions } from '@nestjs/common'
import { hexlify, JsonRpcProvider, Network } from 'ethers'
import type { Logger } from 'pino'
import { loadConfig, type SignerConfig, signerConfigSchema } from '../../libs/config/index.js'
import { createFetch } from '../../libs/http/tls-fetch.js'
import { OpenBaoClient } from '../../libs/openbao/index.js'
import { KeycloakTokenVerifier } from '../../libs/oidc/index.js'
import { SecretRegistry } from '../../libs/secrets/index.js'
import { compilePolicy, type CompiledPolicy, DEFAULT_ESCROW_LIMITS } from '../../libs/tx-policy/index.js'
import { createSignerApp } from './app.js'
import { FactoryChainView } from './chain-view.js'
import { type KeyBackend, LocalKeyBackend, OpenBaoKeyBackend } from './key-backend.js'
import { createLogger } from './logger.js'
import { loadPolicy } from './policy-loader.js'
import { SigningService } from './signing.service.js'

const FOREVER_MS = 100 * 365 * 24 * 60 * 60 * 1000

function buildKeyBackend(config: SignerConfig): KeyBackend {
  if (config.KEY_BACKEND === 'local') {
    const key = new LocalKeyBackend(config.LOCAL_PRIVATE_KEY as string)
    if (config.WALLET_ADDRESS && config.WALLET_ADDRESS.toLowerCase() !== key.address.toLowerCase())
      throw new Error('LOCAL_PRIVATE_KEY does not belong to WALLET_ADDRESS')
    return key
  }
  if (config.BAO_AUTH === 'token' && !config.BAO_TOKEN) throw new Error('BAO_TOKEN is required when BAO_AUTH=token')
  const bao = new OpenBaoClient({
    addr: config.BAO_ADDR as string,
    auth: config.BAO_AUTH,
    role: config.BAO_ROLE,
    token: config.BAO_TOKEN,
    fetchImpl: createFetch({ ca: config.BAO_CA_CERT }, 30_000)
  })
  return new OpenBaoKeyBackend(bao, config.BAO_SECP_MOUNT, config.WALLET_ADDRESS as string)
}

/**
 * HTTPS when a certificate is configured; with `TLS_CLIENT_CA` every client must present a
 * certificate issued by that CA (mTLS from the gateway). Production requires all three.
 */
function buildHttpsOptions(config: SignerConfig): NestApplicationOptions['httpsOptions'] {
  if (!config.TLS_CERT && !config.TLS_KEY && !config.TLS_CLIENT_CA) return undefined
  if (!config.TLS_CERT || !config.TLS_KEY) throw new Error('TLS_CERT and TLS_KEY must be set together (and for TLS_CLIENT_CA)')
  const mtls = Boolean(config.TLS_CLIENT_CA)
  return {
    cert: readFileSync(config.TLS_CERT),
    key: readFileSync(config.TLS_KEY),
    ...(mtls ? { ca: readFileSync(config.TLS_CLIENT_CA as string), requestCert: true, rejectUnauthorized: true } : {})
  }
}

function policySummary(policy: CompiledPolicy) {
  const { config } = policy
  return {
    contracts: {
      factory: config.factory,
      fixedRateExchanges: config.fixedRateExchanges,
      dispensers: config.dispensers,
      escrows: config.escrows,
      legacyEscrows: config.legacyEscrows,
      retiredEscrows: config.retiredEscrows,
      paymentTokens: config.paymentTokens
    },
    escrowLimits: {
      escrowPayees: config.escrowPayees,
      escrowMaxLockedAmount: config.escrowMaxLockedAmount ?? 'maxTokenApprovalPerDay',
      escrowMaxLockSeconds: config.escrowMaxLockSeconds ?? DEFAULT_ESCROW_LIMITS.maxLockSeconds,
      escrowMaxLockCounts: config.escrowMaxLockCounts ?? DEFAULT_ESCROW_LIMITS.maxLockCounts,
      escrowMaxExpirySeconds: config.escrowMaxExpirySeconds ?? DEFAULT_ESCROW_LIMITS.maxExpirySeconds,
      escrowRequireExpiry: config.escrowRequireExpiry ?? false
    },
    functions: config.functions,
    caps: {
      maxTransactionsPerDay: config.maxTransactionsPerDay,
      maxNativeValuePerTx: config.maxNativeValuePerTx,
      maxNativeValuePerDay: config.maxNativeValuePerDay,
      maxGasCostPerDay: config.maxGasCostPerDay,
      maxTokenApprovalPerDay: config.maxTokenApprovalPerDay
    }
  }
}

async function main(log: Logger, config: SignerConfig) {
  const provider = new JsonRpcProvider(config.RPC_URL, config.CHAIN_ID, { cacheTimeout: -1, staticNetwork: true })
  const remoteChainId = BigInt((await provider.send('eth_chainId', [])) as string)
  if (remoteChainId !== BigInt(config.CHAIN_ID))
    throw new Error(`RPC_URL serves chain ${remoteChainId}, but CHAIN_ID is ${config.CHAIN_ID}`)

  const key = buildKeyBackend(config)
  // Fails fast on a wrong mount, account, policy or v-byte handling: signDigest recovers
  // the signature to the wallet address. The digest is random and the signature discarded.
  await key.signDigest(hexlify(randomBytes(32)))

  const policy = compilePolicy(loadPolicy(config.CHAIN_ID, config.POLICY_FILE, config.ESCROW_ADDRESS))
  const chain = new FactoryChainView(provider, policy.config.factory)
  const signing = new SigningService(
    key,
    provider,
    config.CHAIN_ID,
    policy,
    chain,
    log,
    config.RECEIPT_TIMEOUT_SECONDS * 1000
  )
  const verifier = new KeycloakTokenVerifier({
    issuer: config.KEYCLOAK_ISSUER,
    audience: config.SIGNER_AUDIENCE,
    allowedClients: config.SIGNER_ALLOWED_CLIENTS
  })
  const name = Network.from(config.CHAIN_ID).name
  const networks = [{ chainId: config.CHAIN_ID, ...(name && name !== 'unknown' ? { name } : {}) }]

  const httpsOptions = buildHttpsOptions(config)
  const app = await createSignerApp({ signing, verifier, log, networks }, httpsOptions)
  await app.listen(config.PORT)

  log.info(
    {
      wallet: key.address,
      chainId: config.CHAIN_ID,
      keyBackend: key.describe(),
      policy: policySummary(policy),
      audience: config.SIGNER_AUDIENCE,
      allowedClients: config.SIGNER_ALLOWED_CLIENTS,
      transport: httpsOptions ? (httpsOptions.requestCert ? 'https+mtls' : 'https') : 'http',
      port: config.PORT
    },
    'signer started'
  )
  if (policy.config.maxTransactionsPerDay === 0)
    log.warn('maxTransactionsPerDay is 0: every transaction will be refused; set the caps in POLICY_FILE')
  if (!httpsOptions) log.warn('serving plain HTTP: set TLS_CERT, TLS_KEY and TLS_CLIENT_CA outside development')
}

let config: SignerConfig
try {
  config = loadConfig(signerConfigSchema)
} catch (error) {
  process.stderr.write(`${(error as Error).message}\n`)
  process.exit(1)
}
const registry = new SecretRegistry(FOREVER_MS)
// The RPC URL often carries a provider API key.
registry.register(config.RPC_URL, { permanent: true })
registry.register(config.BAO_TOKEN, { permanent: true })
registry.register(config.LOCAL_PRIVATE_KEY, { permanent: true })
registry.register(config.LOCAL_PRIVATE_KEY?.replace(/^0x/, ''), { permanent: true })
const log = createLogger(config.LOG_LEVEL, registry)

main(log, config).catch((error: unknown) => {
  log.fatal({ err: (error as { shortMessage?: string }).shortMessage ?? (error as Error).message }, 'signer failed to start')
  process.exit(1)
})
