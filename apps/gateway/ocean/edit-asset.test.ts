import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { AssetBuilder } from '@deltadao/nautilus'
import type { JobRecord } from '../contracts.js'
import type { NautilusService } from './nautilus.provider.js'
import { OceanExecutors } from './ocean.executors.js'
import { editInputSchema, type EditInput } from './ocean.schemas.js'
import { allowedAddressesOf } from './ocean.tools.js'

const address = '0x' + '1'.repeat(40)
const did = 'did:ope:dataset'
const ctx = {
  requestId: 'test', onBehalfOf: { sub: 'sub', username: 'admin' },
  signal: new AbortController().signal, checkSpend: async () => {}
}

async function edit(changes: Omit<EditInput, 'did'>, addresses = [address]) {
  const asset = {
    id: did, version: '4.1.0', metadata: {}, services: [],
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

test('editing a license URL uses the plain license representation', async () => {
  const url = 'https://org.example/terms.pdf'
  const ddo = await edit({ licenseDocumentUrl: url })
  assert.equal(ddo.metadata.license, url)
})
