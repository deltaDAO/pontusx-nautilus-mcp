import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  AccessKeyTokenSource, getMetadata, IpfsRemoteStore, WalletApi2HttpClient
} from '@deltadao/nautilus'
import { Nft, NftFactory } from '@oceanprotocol/lib'
import { Interface, Wallet, ZeroAddress } from 'ethers'
import { CompactSign, exportJWK, generateKeyPair } from 'jose'
import pino from 'pino'
import { SecretRegistry } from '../../../libs/secrets/index.js'
import type { GatewayConfig, JobRecord } from '../contracts.js'
import { NautilusService } from './nautilus.provider.js'
import { OceanExecutors } from './ocean.executors.js'
import { cc0Details, cc0LegalCode } from './license-document.js'

test('publish and edit sign with the organisation wallet before writing metadata', async (t) => {
  const issuer = 'did:web:org.example'
  const kid = issuer + '#ddo'
  const kmsAlias = 'oe.00000000-0000-4000-8000-000000000001.kms.example'
  const { publicKey, privateKey } = await generateKeyPair('ES256')
  const jwk = await exportJWK(publicKey)
  let publishedKey = jwk
  let listed = true
  let withdrawKeyOnSign = false
  const publisher = Wallet.createRandom()
  const config = {
    CHAIN_ID: 11155420, OCEAN_NODE_URL: 'https://node.example', IPFS_UPLOAD_URL: 'https://store.example',
    PONTUSX_WALLET_URL: 'https://wallet.example', LOG_LEVEL: 'fatal',
    PONTUSX_ACCESS_KEY: 'pxk_a2b3c4d5e6f7g2h3_' + 'T'.repeat(43) + '3vWpsC'
  } as GatewayConfig
  const registry = new SecretRegistry()
  const logger = pino({ enabled: false })
  const signer = {
    provider: { getNetwork: async () => ({ chainId: config.CHAIN_ID }) },
    getAddress: () => publisher.getAddress(), signMessage: (message: string) => publisher.signMessage(message),
    setCallContext() {}, currentCallContext: () => undefined
  }
  t.mock.method(globalThis, 'fetch', async (url: string) => {
    assert.equal(url, 'https://org.example/.well-known/did.json')
    return Response.json({ id: issuer, assertionMethod: listed ? [{ id: kid, controller: issuer, publicKeyJwk: publishedKey }] : [] })
  })
  t.mock.method(AccessKeyTokenSource.prototype, 'check', async () => ({
    ddoSigning: true, presentAsOrg: true, scopes: ['sign_ddo'], walletId: 'org-wallet',
    address: publisher.address, signing: { did: issuer, keyId: kmsAlias }
  }))
  const signed: Record<string, unknown>[] = []
  const wallet = t.mock.method(WalletApi2HttpClient.prototype, 'signDdo', async (
    walletId: string, keyId: string, document: Record<string, unknown>
  ) => {
    assert.equal(walletId, 'org-wallet')
    assert.equal(keyId, kmsAlias)
    assert.equal(document.issuer, issuer)
    signed.push(document)
    if (withdrawKeyOnSign) listed = false
    return new CompactSign(Buffer.from(JSON.stringify(document))).setProtectedHeader({ alg: 'ES256', kid }).sign(privateKey)
  })

  const gateway = new NautilusService(config, signer as never, { credentialProvider: () => undefined } as never, registry, logger)
  const nautilus = await gateway.get()
  const node = nautilus.getNodeClient()
  t.mock.method(node, 'isValidNode', async () => true)
  t.mock.method(node, 'getFileInfo', async () => [{ valid: true }])
  t.mock.method(node, 'getNodeAddress', async () => ZeroAddress)
  t.mock.method(node, 'getIndexerNonceState', async () => undefined)
  t.mock.method(node, 'waitForIndexer', async () => {})
  t.mock.method(node, 'encrypt', async (value: unknown) => '0x' + 'ab'.repeat(Buffer.byteLength(JSON.stringify(value)) + 97))
  const store = t.mock.method(IpfsRemoteStore.prototype, 'put', async () => ({
    type: 'url', url: 'https://store.example/envelope.json', method: 'GET'
  }))

  const nft = '0x' + '1'.repeat(40)
  const token = '0x' + '2'.repeat(40)
  const factory = new Interface([
    'event NFTCreated(address,address indexed,string,address indexed,string,string,bool,address indexed)',
    'event TokenCreated(address indexed,address indexed,string,string,uint256,address)'
  ])
  t.mock.method(NftFactory.prototype, 'createNftWithDatatokenWithDispenser', async () => ({
    wait: async () => ({ logs: [
      factory.encodeEventLog('NFTCreated', [nft, ZeroAddress, 'Dataset', publisher.address, 'NFT', '', true, publisher.address]),
      factory.encodeEventLog('TokenCreated', [token, ZeroAddress, 'Datatoken', 'DT', 10n, publisher.address])
    ] })
  }))
  t.mock.method(Nft.prototype, 'getNftPermissions', async () => ({ updateMetadata: true }))
  t.mock.method(Nft.prototype, 'getMetadata', async () => ['', '', 0, true])
  t.mock.method(Nft.prototype, 'setMetadataTx', async () => ({ to: nft }))
  const writes = t.mock.method(nautilus.getSigner(), 'sendTransaction', async () => ({
    hash: '0x' + '3'.repeat(64), wait: async () => ({ hash: '0x' + '3'.repeat(64), status: 1 })
  }))

  const executors = new OceanExecutors(config, gateway, undefined!, undefined!, registry, undefined!, undefined!, logger).executors()
  const execute = (kind: 'publish_asset' | 'edit_asset', input: Record<string, unknown>) =>
    executors.find(entry => entry.kind === kind)!.execute({ input } as JobRecord, {
      onBehalfOf: { sub: 'sub', username: 'admin' }, requestId: 'test',
      signal: new AbortController().signal, checkSpend: async () => {}
    })
  const publication = {
    name: 'Dataset', author: 'Organisation', description: 'Dataset description', license: cc0LegalCode, licenseName: 'CC0 1.0',
    file: { url: 'https://data.example/file' }, pricing: { type: 'free' }, serviceType: 'access',
    allowedAddresses: [publisher.address], tags: [], timeoutSeconds: 600, prepared: {}
  }
  const { did } = await execute('publish_asset', publication)
  assert.equal(did, signed[0].id)
  assert.deepEqual(getMetadata(signed[0]).license, {
    name: 'CC0 1.0',
    licenseDocuments: [{ name: 'legalcode.txt', ...cc0Details, mirrors: [{ type: 'url', url: cc0LegalCode, method: 'GET' }] }]
  })
  assert.equal(writes.mock.callCount(), 1)

  const legacy = { ...signed[0], issuer: publisher.address }
  t.mock.method(node, 'resolve', async () => legacy)
  await execute('edit_asset', { did, name: 'Updated dataset' })
  assert.equal(signed[1].id, did)
  assert.equal(getMetadata(signed[1]).name, 'Updated dataset')
  assert.equal(writes.mock.callCount(), 2)

  // The key was present at preflight. Its removal must still prevent the final write.
  withdrawKeyOnSign = true
  await assert.rejects(() => execute('edit_asset', { did, name: 'Denied edit' }), /signature could not be verified/)
  listed = true
  await assert.rejects(() => execute('publish_asset', publication), /signature could not be verified/)
  listed = true
  withdrawKeyOnSign = false
  publishedKey = await exportJWK((await generateKeyPair('ES256')).publicKey)
  await assert.rejects(() => execute('publish_asset', publication), /signature could not be verified/)
  assert.equal(wallet.mock.callCount(), 5)
  assert.equal(store.mock.callCount(), 2)
  assert.equal(writes.mock.callCount(), 2)
})
