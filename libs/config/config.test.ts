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
  IPFS_UPLOAD_URL: 'https://ipfs.example.com',
  SIGNER_URL: 'https://signer.internal:3001',
  SIGNER_TLS_CERT: '/tls/tls.crt',
  SIGNER_TLS_KEY: '/tls/tls.key',
  SIGNER_TLS_CA: '/tls/ca.crt',
  WALTID_URL: 'https://waltid.internal',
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
