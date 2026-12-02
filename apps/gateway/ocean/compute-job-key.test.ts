import assert from 'node:assert/strict'
import { it } from 'node:test'
import type { ServicePrice } from './ocean-helpers.js'
import type { ComputeInput } from './ocean.schemas.js'
import { computeJobKey } from './ocean.tools.js'

const dataset = { serviceId: 'data', amount: 0n } as ServicePrice
const algorithm = { serviceId: 'algo', amount: 0n } as ServicePrice
const input: ComputeInput = { datasetDid: 'did:ope:dataset', algorithmDid: 'did:ope:algorithm', computeEnv: 'env' }

it('joins only compute requests with the same resolved inputs and approval terms', () => {
  const key = computeJobKey('alice', input, dataset, algorithm, 10n)
  assert.equal(computeJobKey('alice', { ...input, algorithmServiceId: 'algo', free: false }, dataset, algorithm, 10n), key)
  for (const options of [{ free: true }, { computeEnv: 'other' }, { maxJobDurationSeconds: 100 }, { maxNodeFees: '2' }])
    assert.notEqual(computeJobKey('alice', { ...input, ...options }, dataset, algorithm, 10n), key)
  assert.notEqual(computeJobKey('alice', input, { ...dataset, serviceId: 'other' }, algorithm, 10n), key)
  assert.notEqual(computeJobKey('alice', input, dataset, algorithm, 20n), key)
  assert.notEqual(computeJobKey('alice', input, dataset, { ...algorithm, amount: 1n }, 10n), key)
  const free = { ...input, free: true }
  assert.notEqual(
    computeJobKey('alice', free, dataset, algorithm, 0n),
    computeJobKey('alice', free, dataset, { ...algorithm, serviceId: 'other' }, 0n)
  )
})
