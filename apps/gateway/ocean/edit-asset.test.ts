import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { AssetBuilder } from '@deltadao/nautilus'
import type { JobRecord } from '../contracts.js'
import type { NautilusService } from './nautilus.provider.js'
import { OceanExecutors } from './ocean.executors.js'
import { editInputSchema, type EditInput } from './ocean.schemas.js'
import { cc0Details, cc0LegalCode, editedLicense } from './license-document.js'
import { allowedAddressesOf } from './ocean.tools.js'

const address = '0x' + '1'.repeat(40)
const did = 'did:ope:dataset'
const ctx = {
  requestId: 'test', onBehalfOf: { sub: 'sub', username: 'admin' },
  signal: new AbortController().signal, checkSpend: async () => {}
}

const existingDocument = {
  name: 'terms.txt', fileType: 'text/plain', sha256: 'ef'.repeat(32),
  mirrors: [{ type: 'url', url: 'https://org.example/terms.txt', method: 'GET' }]
}

async function edit(changes: Omit<EditInput, 'did'>, addresses = [address]) {
  const asset = {
    id: did, version: '4.1.0', metadata: { license: { name: 'Existing license', licenseDocuments: [existingDocument] } }, services: [],
    credentials: { match_allow: 'any', allow: [{ type: 'address', values: addresses }] }
  }
  let updated: ReturnType<AssetBuilder['build']> | undefined
  const provider = {
    get: async () => ({
      getAsset: async () => asset,
      edit: async (candidate: ReturnType<AssetBuilder['build']>) => {
        updated = candidate
        return { services: [] }
      }
    }),
    ddoSigner: () => ({ getIssuer: async () => 'did:web:org.example' })
  } as unknown as NautilusService
  const executor = new OceanExecutors(undefined!, provider, undefined!, undefined!, undefined!, undefined!, undefined!, undefined!)
    .executors().find(e => e.kind === 'edit_asset')!
  await executor.execute({ input: { did, ...changes } } as unknown as JobRecord, ctx)
  assert.ok(updated)
  return updated.ddo
}

test('a participant-only edit requires both the address rule and the participant policy', async () => {
  const ddo = await edit({ verifiedAccess: 'Gaia-X Participant' })
  assert.equal(ddo.credentials.match_allow, 'all')
  assert.deepEqual(ddo.credentials.allow?.map(entry => entry.type), ['address', 'SSIpolicyV2'])
})

test('one edit removes wildcard access and grants the explicit confirmed list', async () => {
  const changes = editInputSchema.parse({ did, addAllowedAddresses: [address], removeAllowedAddresses: ['*'] })
  const ddo = await edit(changes, ['*'])
  assert.deepEqual(allowedAddressesOf(ddo.credentials), [address])
  await assert.rejects(() => edit({ removeAllowedAddresses: ['*'] }, ['*']), /allow list would become empty/)
  assert.equal(editInputSchema.safeParse({ did, addAllowedAddresses: ['*'] }).success, false)
})

test('renaming a license preserves the remote document', async () => {
  const name = 'Creative Commons Zero - CC0'
  const ddo = await edit({ license: name })
  assert.deepEqual(ddo.metadata.license, { name, licenseDocuments: [existingDocument] })
})

test('editing a license URL preserves the name and writes a remote document', async () => {
  const url = 'https://org.example/terms.pdf'
  const details = { sha256: 'ab'.repeat(32), fileType: 'application/pdf' }
  const ddo = await edit({ licenseDocumentUrl: url, licenseDocumentDetails: details })
  assert.deepEqual(ddo.metadata.license, {
    name: 'Existing license',
    licenseDocuments: [existingDocument, { name: 'terms.pdf', ...details, mirrors: [{ type: 'url', url, method: 'GET' }] }]
  })
})

test('the pinned CC0 URL needs no details and can be named in the same edit', async () => {
  const ddo = await edit({ license: 'CC0 1.0', licenseDocumentUrl: cc0LegalCode })
  assert.deepEqual(ddo.metadata.license, {
    name: 'CC0 1.0',
    licenseDocuments: [existingDocument, { name: 'legalcode.txt', ...cc0Details, mirrors: [{ type: 'url', url: cc0LegalCode, method: 'GET' }] }]
  })
})

test('an existing document URL updates its details instead of adding a duplicate', async () => {
  const details = { sha256: 'cd'.repeat(32), fileType: 'text/markdown' }
  const ddo = await edit({ licenseDocumentUrl: existingDocument.mirrors[0].url, licenseDocumentDetails: details })
  assert.deepEqual(ddo.metadata.license, { name: 'Existing license', licenseDocuments: [{ ...existingDocument, ...details }] })
})

test('editedLicense handles string licenses and documents without mirrors', () => {
  assert.equal(editedLicense('Old', { license: 'New' }), 'New')
  assert.equal(editedLicense('Old', {}), undefined)
  assert.deepEqual(editedLicense('Old', { licenseDocumentUrl: cc0LegalCode }), {
    name: 'Old', licenseDocuments: [{ name: 'legalcode.txt', ...cc0Details, mirrors: [{ type: 'url', url: cc0LegalCode, method: 'GET' }] }]
  })
  const bare = { name: 'Bare', licenseDocuments: [{ name: 'x', fileType: 'text/plain', sha256: '00'.repeat(32) }] }
  const result = editedLicense(bare as never, { licenseDocumentUrl: cc0LegalCode })
  assert.equal(typeof result === 'object' && result.licenseDocuments?.length, 2)
  assert.throws(() => editedLicense('Old', { licenseDocumentUrl: 'https://org.example/terms.pdf' }), /SHA-256/)
})
