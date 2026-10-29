import { createHash } from 'node:crypto'

/** The genesis value of the chain: the `prev_hash` of the first event. */
export const GENESIS_HASH = '0'.repeat(64)

/**
 * Deterministic JSON: object keys sorted, no whitespace, `undefined` dropped, bigints and
 * dates as strings. Two equal events always hash the same, whatever order the code built
 * them in.
 */
export function canonicalJson(value: unknown): string {
  if (value === undefined) return 'null'
  if (value === null || typeof value === 'number' || typeof value === 'boolean') return JSON.stringify(value)
  if (typeof value === 'string') return JSON.stringify(value)
  if (typeof value === 'bigint') return JSON.stringify(value.toString())
  if (value instanceof Date) return JSON.stringify(value.toISOString())
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(',')}}`
}

/** The fields of an audit event that the hash covers (everything but `hash` itself). */
export interface ChainedEvent {
  seq: number
  ts: string
  prevHash: string
  payload: Record<string, unknown>
}

export function eventHash(event: ChainedEvent): string {
  return createHash('sha256')
    .update(event.prevHash)
    .update('\n')
    .update(canonicalJson({ seq: event.seq, ts: event.ts, payload: event.payload }))
    .digest('hex')
}

export interface ChainBreak {
  seq: number
  reason: 'prev-hash-mismatch' | 'hash-mismatch' | 'sequence-gap'
}

/**
 * Re-walks the chain in `seq` order. Any edited, inserted or deleted row breaks it at that
 * point. A rewrite of the whole tail by a database superuser is detected by comparing the
 * head with the anchors written to the OpenBao audit log.
 */
export function verifyChain(
  events: Iterable<ChainedEvent & { hash: string }>,
  start: { seq: number; hash: string } = { seq: 0, hash: GENESIS_HASH }
): { ok: boolean; head: { seq: number; hash: string }; breaks: ChainBreak[] } {
  const breaks: ChainBreak[] = []
  let previous = start

  for (const event of events) {
    if (event.seq !== previous.seq + 1) breaks.push({ seq: event.seq, reason: 'sequence-gap' })
    if (event.prevHash !== previous.hash) breaks.push({ seq: event.seq, reason: 'prev-hash-mismatch' })
    if (eventHash(event) !== event.hash) breaks.push({ seq: event.seq, reason: 'hash-mismatch' })
    previous = { seq: event.seq, hash: event.hash }
  }

  return { ok: breaks.length === 0, head: previous, breaks }
}
