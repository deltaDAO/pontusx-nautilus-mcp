import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { CreateJobRequest, GatewayConfig, JobRecord, JobService, NextcloudService } from '../contracts.js'
import { NautilusService } from './nautilus.provider.js'
import { OceanTools } from './ocean.tools.js'
import { OceanExecutors } from './ocean.executors.js'
import { cc0Details, cc0LegalCode } from './license-document.js'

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

test('publish_asset summarises the pinned CC0 document, tags and description', async () => {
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
  const input = {
    name: 'Weather', author: 'deltaDAO AG', description: 'Weather observations', license: cc0LegalCode,
    licenseName: 'Creative Commons Zero - CC0', tags: ['cooperants'], allowedAddresses: ['0x' + '2'.repeat(40)],
    file: { url: 'https://data.example/weather.csv' }, pricing: { type: 'free' }, timeoutSeconds: 600, serviceType: 'access'
  }
  await assert.rejects(() => tool.handler(tool.input.parse({ ...input, license: 'CC0' }), ctx), /licenseName requires/)
  await tool.handler(tool.input.parse(input), ctx)
  const [{ summary }] = requests
  assert.equal(summary.licenseName, input.licenseName)
  assert.deepEqual(summary.tags, input.tags)
  assert.equal(summary.description, input.description)
  assert.deepEqual(summary.licenseDocument, {
    url: cc0LegalCode, ...cc0Details, digest: 'CC0 legal code digest pinned by the gateway'
  })
})

test('a failed recovery can itself be resumed with the same publication inputs', async () => {
  const endpoint = 'https://node.example'
  const publisher = '0x' + '1'.repeat(40)
  const nft = '0x' + '3'.repeat(40)
  const config = { OCEAN_NODE_URL: endpoint, TRUSTED_NODES: [endpoint] } as GatewayConfig
  const provider = { walletAddress: async () => publisher } as NautilusService
  const requests: CreateJobRequest[] = []
  const queue = { create: async (job: CreateJobRequest) => {
    requests.push(job)
    return { jobId: 'job', confirmUrl: 'https://gateway.example/confirm', existing: false }
  } } as JobService
  const input = {
    name: 'Weather', author: 'deltaDAO AG', description: 'Weather observations', license: 'CC0',
    allowedAddresses: [publisher], file: { url: 'https://data.example/weather.csv' },
    pricing: { type: 'free' }, timeoutSeconds: 600, serviceType: 'access'
  }
  const jobB = '00000000-0000-4000-8000-00000000000b'
  let original: Record<string, unknown> | undefined
  const db = { db: { select: () => ({ from: () => ({ where: () => ({ limit: async () => original ? [original] : [] }) }) }) } }
  const tool = new OceanTools(config, provider, queue, undefined!, undefined!, db as never)
    .definitions().find(entry => entry.name === 'publish_asset')!
  const ctx = { requestId: 'test', principal: { sub: 'sub', username: 'admin', clientId: 'client', roles: [] } }
  const parsed = tool.input.parse(input)
  // Job B was itself a recovery of job A, so its stored input carries resumeFromJobId: '00000000-0000-4000-8000-00000000000a'.
  original = {
    input: { ...parsed, resumeFromJobId: '00000000-0000-4000-8000-00000000000a', prepared: { resumeNft: nft } }, confirmedAt: new Date(), wallet: publisher,
    error: `publish incomplete: NFT ${nft} was created (datatokens: none).`
  }
  await tool.handler(tool.input.parse({ ...input, resumeFromJobId: jobB }), ctx)
  assert.equal(requests[0].summary.nftAddress, nft)
  assert.equal(requests[0].summary.originalJob, jobB)
  await assert.rejects(() => tool.handler(tool.input.parse({ ...input, name: 'Other', resumeFromJobId: jobB }), ctx), /same publisher and publication inputs/)
  original = undefined
  await assert.rejects(() => tool.handler(tool.input.parse({ ...input, resumeFromJobId: jobB }), ctx), /recovery requires/)
  assert.equal(requests.length, 1)
})
