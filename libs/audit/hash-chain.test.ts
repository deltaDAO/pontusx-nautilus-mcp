import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { canonicalJson, type ChainedEvent, eventHash, GENESIS_HASH, verifyChain } from './hash-chain.js'

type Row = ChainedEvent & { hash: string }

function buildChain(payloads: Array<Record<string, unknown>>): Row[] {
  const rows: Row[] = []
  let prevHash = GENESIS_HASH
  payloads.forEach((payload, index) => {
    const event = { seq: index + 1, ts: `2026-10-29T12:00:0${index}.000Z`, prevHash, payload }
    const hash = eventHash(event)
    rows.push({ ...event, hash })
    prevHash = hash
  })
  return rows
}

const chain = () =>
  buildChain([
    { action: 'publish_asset', sub: 'u1', txHash: `0x${'aa'.repeat(32)}` },
    { action: 'access_asset', sub: 'u2', amount: 10n },
    { action: 'audit_query', sub: 'admin' },
    { action: 'revoke_asset', sub: 'u1' }
  ])

describe('canonicalJson', () => {
  it('is independent of key order and drops undefined', () => {
    assert.equal(canonicalJson({ b: 1, a: { d: [1, { y: 2, x: 1 }], c: undefined } }), '{"a":{"d":[1,{"x":1,"y":2}]},"b":1}')
    assert.equal(canonicalJson({ a: 1, b: 2 }), canonicalJson({ b: 2, a: 1 }))
  })

  it('writes bigints and dates as strings', () => {
    assert.equal(canonicalJson({ n: 10n ** 20n, t: new Date('2026-10-29T00:00:00Z') }), '{"n":"100000000000000000000","t":"2026-10-29T00:00:00.000Z"}')
    assert.equal(canonicalJson(undefined), 'null')
    assert.equal(canonicalJson([undefined, null, 'x']), '[null,null,"x"]')
  })
})

describe('verifyChain', () => {
  it('verifies an intact chain and returns its head', () => {
    const rows = chain()
    const result = verifyChain(rows)
    assert.equal(result.ok, true)
    assert.deepEqual(result.head, { seq: 4, hash: rows[3].hash })
    assert.deepEqual(result.breaks, [])
  })

  it('verifies a segment from a known start', () => {
    const rows = chain()
    assert.equal(verifyChain(rows.slice(2), { seq: 2, hash: rows[1].hash }).ok, true)
  })

  it('detects an edited row', () => {
    const rows = chain()
    rows[1] = { ...rows[1], payload: { ...rows[1].payload, sub: 'someone-else' } }
    const result = verifyChain(rows)
    assert.equal(result.ok, false)
    assert.deepEqual(result.breaks, [{ seq: 2, reason: 'hash-mismatch' }])
  })

  it('detects an edited row whose hash was recomputed', () => {
    const rows = chain()
    const edited = { ...rows[1], payload: { action: 'nothing' } }
    rows[1] = { ...edited, hash: eventHash(edited) }
    assert.deepEqual(verifyChain(rows).breaks, [{ seq: 3, reason: 'prev-hash-mismatch' }])
  })

  it('detects a deleted row', () => {
    const rows = chain()
    rows.splice(1, 1)
    const reasons = verifyChain(rows).breaks.map((b) => `${b.seq}:${b.reason}`)
    assert.deepEqual(reasons, ['3:sequence-gap', '3:prev-hash-mismatch'])
  })

  it('detects reordered rows', () => {
    const rows = chain()
    ;[rows[1], rows[2]] = [rows[2], rows[1]]
    const result = verifyChain(rows)
    assert.equal(result.ok, false)
    assert.ok(result.breaks.some((b) => b.reason === 'sequence-gap'))
    assert.ok(result.breaks.some((b) => b.reason === 'prev-hash-mismatch'))
  })

  it('detects a changed timestamp', () => {
    const rows = chain()
    rows[0] = { ...rows[0], ts: '2020-01-01T00:00:00.000Z' }
    assert.deepEqual(verifyChain(rows).breaks, [{ seq: 1, reason: 'hash-mismatch' }])
  })
})
