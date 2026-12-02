import assert from 'node:assert/strict'
import { mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { gatewayConfigSchema, loadConfig, signerConfigSchema, withFileSecrets } from './index.js'

const gatewayEnv = (overrides: Record<string, string | undefined> = {}): NodeJS.ProcessEnv => ({
  NODE_ENV: 'production',
  PUBLIC_URL: 'https://mcp.example.com',
  KEYCLOAK_ISSUER: 'https://id.example.com/realms/acme',
  KEYCLOAK_GATEWAY_CLIENT_SECRET: 'gateway-secret-0123456789',
  KEYCLOAK_SIGNER_CLIENT_SECRET: 'signer-secret-0123456789',
  SESSION_SECRET: 'x'.repeat(44),
  DATABASE_URL: 'postgres://app@db/nautilus',
  AUDIT_DATABASE_URL: 'postgres://audit_writer@db/nautilus',
  CHAIN_ID: '11155111',
  RPC_URL: 'https://rpc.example.com',
  OCEAN_NODE_URL: 'https://node.example.com',
  REMOTE_STORE: 'ipfs',
  IPFS_UPLOAD_URL: 'https://ipfs.example.com/pinning/pinFileToIPFS',
  IPFS_GATEWAY_URL: 'https://gateway.example.com',
  SIGNER_URL: 'https://signer.internal:3001',
  SIGNER_TLS_CERT: '/tls/tls.crt',
  SIGNER_TLS_KEY: '/tls/tls.key',
  SIGNER_TLS_CA: '/tls/ca.crt',
  PONTUSX_WALLET_URL: 'https://wallet.example.com',
  PONTUSX_ACCESS_KEY_FILE: '/run/secrets/pontusx-access-key',
  NEXTCLOUD_URL: 'https://cloud.example.com',
  NEXTCLOUD_APP_PASSWORD: 'app-password-123',
  BAO_ADDR: 'https://bao.internal:8200',
  ...overrides
})

const signerEnv = (overrides: Record<string, string | undefined> = {}): NodeJS.ProcessEnv => ({
  NODE_ENV: 'production',
  KEYCLOAK_ISSUER: 'https://id.example.com/realms/acme',
  CHAIN_ID: '11155111',
  RPC_URL: 'https://rpc.example.com',
  BAO_ADDR: 'https://bao.internal:8200',
  WALLET_ADDRESS: '0x1B083D8584dd3e6Ff37d04a6e7e82b5F622f3985',
  TLS_CERT: '/tls/tls.crt',
  TLS_KEY: '/tls/tls.key',
  TLS_CLIENT_CA: '/tls/ca.crt',
  ...overrides
})

function invalid(fn: () => unknown, key: string) {
  assert.throws(fn, (error: Error) => {
    assert.match(error.message, /^Invalid configuration:/)
    assert.ok(error.message.includes(`- ${key}:`), error.message)
    return true
  })
}

describe('gateway config', () => {
  it('accepts a complete production configuration', () => {
    const config = loadConfig(gatewayConfigSchema, gatewayEnv())
    assert.equal(config.CHAIN_ID, 11155111)
    assert.deepEqual(config.TRUSTED_NODES, ['https://node.example.com'])
    assert.equal(config.SECRETS_BACKEND, 'openbao')
  })

  it('requires a separate audit database role in production', () => {
    invalid(() => loadConfig(gatewayConfigSchema, gatewayEnv({ AUDIT_DATABASE_URL: 'postgres://app@db/nautilus' })), 'AUDIT_DATABASE_URL')
  })

  it('refuses env secrets in production but allows them in development', () => {
    invalid(() => loadConfig(gatewayConfigSchema, gatewayEnv({ SECRETS_BACKEND: 'env' })), 'SECRETS_BACKEND')
    assert.equal(loadConfig(gatewayConfigSchema, gatewayEnv({ SECRETS_BACKEND: 'env', NODE_ENV: 'development' })).SECRETS_BACKEND, 'env')
  })

  it('requires mTLS to the signer in production', () => {
    invalid(() => loadConfig(gatewayConfigSchema, gatewayEnv({ SIGNER_TLS_CA: undefined })), 'SIGNER_TLS_CERT')
  })

  it('refuses plain http URLs', () => {
    invalid(() => loadConfig(gatewayConfigSchema, gatewayEnv({ RPC_URL: 'http://rpc.example.com' })), 'RPC_URL')
  })

  it('names every problem at once', () => {
    assert.throws(
      () => loadConfig(gatewayConfigSchema, gatewayEnv({ PUBLIC_URL: undefined, SESSION_SECRET: 'short' })),
      (error: Error) => error.message.includes('- PUBLIC_URL:') && error.message.includes('- SESSION_SECRET:')
    )
  })
})

describe('signer config', () => {
  it('accepts a production configuration with OpenBao and mTLS', () => {
    const config = loadConfig(signerConfigSchema, signerEnv())
    assert.equal(config.KEY_BACKEND, 'openbao')
    assert.deepEqual(config.SIGNER_ALLOWED_CLIENTS, ['nautilus-signer-caller'])
  })

  it('passes the configured transaction policy path to the signer', () => {
    const path = '/etc/nautilus/policy.json'
    assert.equal(loadConfig(signerConfigSchema, signerEnv({ POLICY_FILE: path })).POLICY_FILE, path)
  })

  it('refuses a local key in production', () => {
    invalid(() => loadConfig(signerConfigSchema, signerEnv({ KEY_BACKEND: 'local', LOCAL_PRIVATE_KEY: '0x01' })), 'KEY_BACKEND')
    const dev = loadConfig(signerConfigSchema, signerEnv({ NODE_ENV: 'development', KEY_BACKEND: 'local', LOCAL_PRIVATE_KEY: '0x01' }))
    assert.equal(dev.KEY_BACKEND, 'local')
  })

  it('requires mTLS in production', () => {
    invalid(() => loadConfig(signerConfigSchema, signerEnv({ TLS_CLIENT_CA: undefined })), 'TLS_CLIENT_CA')
  })

  it('requires the wallet address for OpenBao', () => {
    invalid(() => loadConfig(signerConfigSchema, signerEnv({ WALLET_ADDRESS: undefined })), 'WALLET_ADDRESS')
    invalid(() => loadConfig(signerConfigSchema, signerEnv({ WALLET_ADDRESS: '0x1234' })), 'WALLET_ADDRESS')
  })

  it('takes an optional ESCROW_ADDRESS; empty counts as unset', () => {
    const escrow = '0xfa48673a7C36A2A768f89AC1ee8C355D5c367B02'
    assert.equal(loadConfig(signerConfigSchema, signerEnv({ ESCROW_ADDRESS: escrow })).ESCROW_ADDRESS, escrow)
    assert.equal(loadConfig(signerConfigSchema, signerEnv({ ESCROW_ADDRESS: '' })).ESCROW_ADDRESS, undefined)
    invalid(() => loadConfig(signerConfigSchema, signerEnv({ ESCROW_ADDRESS: 'escrow' })), 'ESCROW_ADDRESS')
  })
})

describe('access key', () => {
  it('keeps PONTUSX_ACCESS_KEY_FILE as a path, for nautilus to read and re-read', () => {
    const config = loadConfig(gatewayConfigSchema, gatewayEnv())
    assert.equal(config.PONTUSX_ACCESS_KEY_FILE, '/run/secrets/pontusx-access-key')
    assert.equal(config.PONTUSX_ACCESS_KEY, undefined)
    assert.equal(config.PONTUSX_WALLET_URL, 'https://wallet.example.com')
  })

  it('takes the key directly instead', () => {
    const config = loadConfig(
      gatewayConfigSchema,
      gatewayEnv({ PONTUSX_ACCESS_KEY_FILE: undefined, PONTUSX_ACCESS_KEY: 'pxk_direct' })
    )
    assert.equal(config.PONTUSX_ACCESS_KEY, 'pxk_direct')
  })

  it('needs exactly one of the key and the key file', () => {
    invalid(() => loadConfig(gatewayConfigSchema, gatewayEnv({ PONTUSX_ACCESS_KEY_FILE: undefined })), 'PONTUSX_ACCESS_KEY_FILE')
    invalid(() => loadConfig(gatewayConfigSchema, gatewayEnv({ PONTUSX_ACCESS_KEY: 'pxk_direct' })), 'PONTUSX_ACCESS_KEY_FILE')
  })

  it('takes an optional escrow address for nautilus, and refuses anything else', () => {
    const escrow = '0x8bA04715B1b210f710426b21A29887EEd4EA6751'
    assert.equal(loadConfig(gatewayConfigSchema, gatewayEnv({ ESCROW_ADDRESS: escrow })).ESCROW_ADDRESS, escrow)
    assert.equal(loadConfig(gatewayConfigSchema, gatewayEnv()).ESCROW_ADDRESS, undefined)
    invalid(() => loadConfig(gatewayConfigSchema, gatewayEnv({ ESCROW_ADDRESS: 'escrow' })), 'ESCROW_ADDRESS')
  })

  it('needs the wallet URL, over https', () => {
    invalid(() => loadConfig(gatewayConfigSchema, gatewayEnv({ PONTUSX_WALLET_URL: undefined })), 'PONTUSX_WALLET_URL')
    invalid(() => loadConfig(gatewayConfigSchema, gatewayEnv({ PONTUSX_WALLET_URL: 'http://wallet.example.com' })), 'PONTUSX_WALLET_URL')
  })
})

describe('_FILE secrets', () => {
  const dir = mkdtempSync(join(tmpdir(), 'config-'))
  const file = join(dir, 'secret')
  writeFileSync(file, 'from-file-secret-0123456789\n')

  it('reads NAME from the file named by NAME_FILE, trimmed', () => {
    assert.deepEqual(withFileSecrets({ A_FILE: file, B: 'b' }), { A: 'from-file-secret-0123456789', B: 'b' })
  })

  it('prefers an explicit NAME over NAME_FILE', () => {
    assert.deepEqual(withFileSecrets({ A_FILE: file, A: 'direct' }), { A: 'direct' })
  })

  it('feeds file secrets into the schema', () => {
    const config = loadConfig(
      gatewayConfigSchema,
      gatewayEnv({ KEYCLOAK_GATEWAY_CLIENT_SECRET: undefined, KEYCLOAK_GATEWAY_CLIENT_SECRET_FILE: file })
    )
    assert.equal(config.KEYCLOAK_GATEWAY_CLIENT_SECRET, 'from-file-secret-0123456789')
  })

  it('fails when the file is missing', () => {
    assert.throws(() => withFileSecrets({ A_FILE: join(dir, 'missing') }), /ENOENT/)
  })
})

describe('default network', () => {
  const devEURAU = '0xD35141583f374d401fee1BFdDc35910E1D33a588'

  it('defaults to OP Sepolia, its public RPC and devEURAU', () => {
    const config = loadConfig(gatewayConfigSchema, gatewayEnv({ CHAIN_ID: undefined, RPC_URL: undefined }))
    assert.equal(config.CHAIN_ID, 11155420)
    assert.equal(config.RPC_URL, 'https://sepolia.optimism.io')
    assert.equal(config.PAYMENT_TOKEN, devEURAU)
  })

  it('treats empty variables as unset', () => {
    const config = loadConfig(gatewayConfigSchema, gatewayEnv({ CHAIN_ID: '', RPC_URL: '', PAYMENT_TOKEN: '' }))
    assert.equal(config.CHAIN_ID, 11155420)
    assert.equal(config.PAYMENT_TOKEN, devEURAU)
  })

  it('keeps an explicit payment token and needs an RPC for unknown chains', () => {
    const other = '0x1B083D8584dd3e6Ff37d04a6e7e82b5F622f3985'
    assert.equal(loadConfig(gatewayConfigSchema, gatewayEnv({ CHAIN_ID: '11155420', PAYMENT_TOKEN: other })).PAYMENT_TOKEN, other)
    assert.equal(loadConfig(gatewayConfigSchema, gatewayEnv({ CHAIN_ID: '11155111' })).PAYMENT_TOKEN, undefined)
    assert.throws(() => loadConfig(gatewayConfigSchema, gatewayEnv({ CHAIN_ID: '11155111', RPC_URL: undefined })), /RPC_URL/)
  })

  it('gives the signer the same defaults', () => {
    const config = loadConfig(signerConfigSchema, signerEnv({ CHAIN_ID: undefined, RPC_URL: undefined }))
    assert.equal(config.CHAIN_ID, 11155420)
    assert.equal(config.RPC_URL, 'https://sepolia.optimism.io')
  })
})

describe('DDO store', () => {
  const s3 = {
    REMOTE_STORE: 's3',
    IPFS_UPLOAD_URL: undefined,
    IPFS_GATEWAY_URL: undefined,
    S3_ENDPOINT: 'https://s3.customer.example',
    S3_BUCKET: 'ddos',
    S3_WRITE_ACCESS_KEY_ID: 'write-id',
    S3_WRITE_SECRET_ACCESS_KEY: 'write-secret',
    S3_READ_ACCESS_KEY_ID: 'read-id',
    S3_READ_SECRET_ACCESS_KEY: 'read-secret'
  }

  it('defaults to IPFS with an upload probe and read-back', () => {
    const config = loadConfig(gatewayConfigSchema, gatewayEnv({ REMOTE_STORE: undefined }))
    assert.equal(config.REMOTE_STORE, 'ipfs')
    assert.equal(config.IPFS_PROBE, 'upload')
    assert.equal(config.IPFS_VERIFY, true)
  })

  it('needs a read-back gateway for a pinning service, but not for Kubo or with IPFS_VERIFY=false', () => {
    invalid(() => loadConfig(gatewayConfigSchema, gatewayEnv({ IPFS_GATEWAY_URL: undefined })), 'IPFS_GATEWAY_URL')
    const kubo = gatewayEnv({ IPFS_GATEWAY_URL: undefined, IPFS_UPLOAD_URL: 'https://ipfs.example.com/api/v0/add' })
    assert.equal(loadConfig(gatewayConfigSchema, kubo).IPFS_GATEWAY_URL, undefined)
    assert.equal(loadConfig(gatewayConfigSchema, gatewayEnv({ IPFS_GATEWAY_URL: undefined, IPFS_VERIFY: 'false' })).IPFS_VERIFY, false)
  })

  it('accepts the customer S3 bucket with separate write and read keys', () => {
    const config = loadConfig(gatewayConfigSchema, gatewayEnv(s3))
    assert.equal(config.REMOTE_STORE, 's3')
    assert.equal(config.S3_PREFIX, 'ddo/')
  })

  it('requires every S3 key and refuses a shared read/write key', () => {
    invalid(() => loadConfig(gatewayConfigSchema, gatewayEnv({ ...s3, S3_READ_SECRET_ACCESS_KEY: undefined })), 'S3_READ_SECRET_ACCESS_KEY')
    invalid(() => loadConfig(gatewayConfigSchema, gatewayEnv({ ...s3, S3_READ_ACCESS_KEY_ID: 'write-id' })), 'S3_READ_ACCESS_KEY_ID')
  })
})
