import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { newSecretId, originAllowed, parseSecretRef } from './ref.js'

describe('parseSecretRef', () => {
  it('parses bao and env references', () => {
    assert.deepEqual(parseSecretRef('secret://bao/abc_DEF-123'), { backend: 'bao', id: 'abc_DEF-123' })
    assert.deepEqual(parseSecretRef('secret://env/NEXTCLOUD_PASSWORD'), { backend: 'env', id: 'NEXTCLOUD_PASSWORD' })
  })

  it('rejects anything else', () => {
    for (const ref of [
      'secret://vault/abc',
      'secret://bao/',
      'secret://bao/a/b',
      'secret://bao/../x',
      'secret://bao/abc?x=1',
      ' secret://bao/abc',
      'secret://bao/abc\n',
      `secret://bao/${'a'.repeat(129)}`,
      'hunter2'
    ])
      assert.throws(() => parseSecretRef(ref), /not a secret reference/, ref)
  })

  it('generates ids that parse', () => {
    const id = newSecretId()
    assert.notEqual(id, newSecretId())
    assert.deepEqual(parseSecretRef(`secret://bao/${id}`), { backend: 'bao', id })
  })
})

describe('originAllowed', () => {
  const allowed = ['https://files.example.com', 'https://s3.example.com:9000/bucket']

  it('allows URLs on an allowed origin', () => {
    assert.equal(originAllowed('https://files.example.com/a/b?c=1', allowed), true)
    assert.equal(originAllowed('https://FILES.example.com/x', allowed), true)
    assert.equal(originAllowed('https://s3.example.com:9000/other', allowed), true)
  })

  it('rejects lookalike and different origins', () => {
    for (const url of [
      'https://files.example.com.evil.net/x',
      'https://evil.net/files.example.com',
      'https://files.example.com@evil.net/x',
      'https://evilfiles.example.com/x',
      'https://sub.files.example.com/x',
      'http://files.example.com/x',
      'https://files.example.com:8443/x',
      'https://s3.example.com/bucket',
      'https://xn--fles-0ra.example.com/x',
      'not a url',
      ''
    ])
      assert.equal(originAllowed(url, allowed), false, url)
  })

  it('ignores malformed allow-list entries', () => {
    assert.equal(originAllowed('https://files.example.com/x', ['nonsense']), false)
  })
})
