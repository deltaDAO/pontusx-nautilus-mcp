import assert from 'node:assert/strict'
import { it } from 'node:test'
import { searchDocuments } from './ocean-helpers.js'

it('reads Aquarius groups in order and preserves Elasticsearch search results', () => {
  const first = { id: 'a' }
  const second = { id: 'b' }
  assert.deepEqual(searchDocuments([{ results: [first] }, { results: [] }, { results: [second] }]), [first, second])
  assert.deepEqual(searchDocuments({ hits: { hits: [{ _source: first }] } }), [first])
  assert.deepEqual(searchDocuments([]), [])
  assert.throws(() => searchDocuments([{ unexpected: [] }]), /unexpected Aquarius result group/)
})
