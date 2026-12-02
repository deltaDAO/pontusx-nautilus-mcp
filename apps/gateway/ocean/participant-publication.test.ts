import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { CreateJobRequest, GatewayConfig, JobRecord, JobService, NextcloudService } from '../contracts.js'
import { NautilusService } from './nautilus.provider.js'
import { OceanTools } from './ocean.tools.js'
import { OceanExecutors } from './ocean.executors.js'

test('publish_asset confirms wildcard participant access and its metadata for download and compute', async () => {
  const endpoint = 'https://node.example'
  const config = { OCEAN_NODE_URL: endpoint, TRUSTED_NODES: [endpoint] } as GatewayConfig
  const provider = { walletAddress: async () => '0x' + '1'.repeat(40) } as NautilusService
  const requests: CreateJobRequest[] = []
  const queue = { create: async (job: CreateJobRequest) => {
    requests.push(job)
    return { jobId: 'job', confirmUrl: 'https://gateway.example/confirm', existing: false }
  } } as JobService
  const tool = new OceanTools(config, provider, queue, undefined!, undefined!, undefined!)
    .definitions().find(entry => entry.name === 'publish_asset')!
  const ctx = { requestId: 'test', principal: { sub: 'sub', username: 'admin', clientId: 'client', roles: [] } }
  const terms = {
    allowedAddresses: ['*'], verifiedAccess: 'Gaia-X Participant', copyrightHolder: 'deltaDAO AG',
    participantCredentialUrl: 'https://issuer.example/legalperson.jwt'
  }
  const input = {
    ...terms, name: 'Weather', author: 'deltaDAO AG', description: 'Weather observations', license: 'CC0',
    file: { url: 'https://data.example/weather.csv' }, pricing: { type: 'free' }, timeoutSeconds: 600, serviceType: 'access'
  }
  const run = (changes = {}) => tool.handler(tool.input.parse({ ...input, ...changes }), ctx)
  await assert.rejects(() => run({ verifiedAccess: undefined }), /requires Gaia-X Participant/)
  assert.equal(requests.length, 0)
  await run()
  const algorithms = ['did:ope:temperature']
  await run({ serviceType: 'compute', trustedAlgorithmDids: algorithms })
  assert.equal(requests.length, 2)
  for (const { summary } of requests) {
    for (const [field, value] of Object.entries(terms)) assert.deepEqual(summary[field], value)
    assert.equal(summary.orderValiditySeconds, 600)
  }
  assert.deepEqual(requests[1].summary.trustedAlgorithmDids, algorithms)
})

test('a missing assertion key fails publication before creating a share or minting', async (t) => {
  const events: string[] = []
  const issuer = 'did:web:org.example'
  const provider = new NautilusService(undefined!, undefined!, undefined!, undefined!, undefined!)
  const address = '0x' + '1'.repeat(40)
  t.mock.method(provider, 'get', async () => ({ publish: () => events.push('mint') }))
  t.mock.method(provider, 'walletAddress', async () => address)
  t.mock.method(provider, 'ddoSigner', () => ({ tokenSource: {
    preferAddress: (preferred: string) => assert.equal(preferred, address),
    check: async () => ({ signing: { did: issuer, keyId: 'absent' } })
  } }))
  t.mock.method(globalThis, 'fetch', async () => {
    events.push('resolve issuer')
    return Response.json({ id: issuer, assertionMethod: [{
      id: issuer + '#other', controller: issuer, publicKeyJwk: { kty: 'RSA', n: 'sXch', e: 'AQAB' }
    }] })
  })
  const nextcloud = { createShare: () => events.push('share') }
  const executor = new OceanExecutors(undefined!, provider, nextcloud as unknown as NextcloudService,
    undefined!, undefined!, undefined!, undefined!, undefined!).executors().find(e => e.kind === 'publish_asset')!
  const job = { input: { file: { nextcloudPath: 'dataset.csv' }, prepared: { nextcloudPath: 'dataset.csv' } } } as unknown as JobRecord
  await assert.rejects(() => executor.execute(job, {
    onBehalfOf: { sub: 'sub', username: 'admin' }, requestId: 'test',
    signal: new AbortController().signal, checkSpend: async () => {}
  }), /not an assertion method/)
  assert.deepEqual(events, ['resolve issuer'])
})
