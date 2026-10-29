import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  abortableStream,
  assertContentLength,
  DownloadError,
  downloadLimits,
  effectiveMaxBytes,
  fetchSameOrigin,
  limitBytes,
  sameOriginRedirect
} from './download.js'

async function drain(stream: ReadableStream<Uint8Array>): Promise<number> {
  let total = 0
  const reader = stream.getReader()
  for (;;) {
    const { value, done } = await reader.read()
    if (done) return total
    total += value.byteLength
  }
}

const streamOf = (...sizes: number[]) =>
  new ReadableStream<Uint8Array>({
    start(controller) {
      for (const size of sizes) controller.enqueue(new Uint8Array(size))
      controller.close()
    }
  })

describe('downloadLimits', () => {
  it('defaults to 600 s and 5 GiB', () => {
    assert.deepEqual(downloadLimits({}), { timeoutMs: 600_000, maxBytes: 5 * 1024 ** 3 })
  })

  it('reads the env and ignores invalid values', () => {
    assert.deepEqual(downloadLimits({ DOWNLOAD_TIMEOUT_SECONDS: '30', MAX_DOWNLOAD_BYTES: '1000' }), {
      timeoutMs: 30_000,
      maxBytes: 1000
    })
    assert.deepEqual(downloadLimits({ DOWNLOAD_TIMEOUT_SECONDS: '-1', MAX_DOWNLOAD_BYTES: 'x' }), {
      timeoutMs: 600_000,
      maxBytes: 5 * 1024 ** 3
    })
  })
})

describe('effectiveMaxBytes', () => {
  it('uses a smaller declared size only', () => {
    assert.equal(effectiveMaxBytes(1000, 10), 10)
    assert.equal(effectiveMaxBytes(1000, '10'), 10)
    assert.equal(effectiveMaxBytes(1000, 5000), 1000)
    for (const bad of [undefined, -1, 1.5, 'abc', {}]) assert.equal(effectiveMaxBytes(1000, bad), 1000)
  })
})

describe('sameOriginRedirect', () => {
  const origin = 'https://node.example'
  it('resolves relative and same-origin locations', () => {
    assert.equal(sameOriginRedirect(`${origin}/a/b`, '../c', origin).toString(), `${origin}/c`)
    assert.equal(sameOriginRedirect(`${origin}/a`, `${origin}/x?y=1`, origin).toString(), `${origin}/x?y=1`)
  })

  it('refuses other origins and missing locations', () => {
    for (const location of [
      'https://evil.example/x',
      'http://node.example/x',
      'https://node.example:8443/x',
      '//evil.example/x',
      'http://169.254.169.254/latest/meta-data'
    ])
      assert.throws(() => sameOriginRedirect(`${origin}/a`, location, origin), DownloadError, location)
    assert.throws(() => sameOriginRedirect(`${origin}/a`, null, origin), DownloadError)
  })
})

describe('fetchSameOrigin', () => {
  const redirect = (location: string) => new Response(null, { status: 302, headers: { location } })

  it('follows up to three same-origin redirects without following automatically', async () => {
    const seen: Array<{ url: string; redirect?: RequestRedirect }> = []
    const answers = [redirect('/1'), redirect('/2'), redirect('/3'), new Response('ok')]
    const fetchImpl = (async (url: string, init?: RequestInit) => {
      seen.push({ url, redirect: init?.redirect })
      return answers.shift() as Response
    }) as unknown as typeof fetch
    const response = await fetchSameOrigin('https://node.example/start', { signal: new AbortController().signal, fetchImpl })
    assert.equal(await response.text(), 'ok')
    assert.deepEqual(
      seen.map((entry) => entry.url),
      ['https://node.example/start', 'https://node.example/1', 'https://node.example/2', 'https://node.example/3']
    )
    assert.ok(seen.every((entry) => entry.redirect === 'manual'))
  })

  it('refuses a fourth redirect', async () => {
    const fetchImpl = (async () => redirect('/again')) as unknown as typeof fetch
    await assert.rejects(
      fetchSameOrigin('https://node.example/start', { signal: new AbortController().signal, fetchImpl }),
      /more than 3 times/
    )
  })

  it('refuses a redirect to another origin', async () => {
    const fetchImpl = (async () => redirect('http://127.0.0.1:8080/admin')) as unknown as typeof fetch
    await assert.rejects(
      fetchSameOrigin('https://node.example/start', { signal: new AbortController().signal, fetchImpl }),
      /another origin/
    )
  })
})

describe('limitBytes and assertContentLength', () => {
  it('passes a body within the cap', async () => {
    assert.equal(await drain(limitBytes(streamOf(4, 6), 10)), 10)
  })

  it('errors once the body exceeds the cap', async () => {
    await assert.rejects(drain(limitBytes(streamOf(4, 6, 1), 10)), /larger than the limit of 10 bytes/)
  })

  it('refuses a declared length over the cap', () => {
    assertContentLength(null, 10)
    assertContentLength('10', 10)
    assertContentLength('garbage', 10)
    assert.throws(() => assertContentLength('11', 10), DownloadError)
  })
})

describe('abortableStream', () => {
  it('stops a stalled source when the signal aborts', async () => {
    let returned = false
    const stalled: AsyncIterable<Uint8Array> = {
      [Symbol.asyncIterator]() {
        return {
          next: () => new Promise<IteratorResult<Uint8Array>>(() => undefined),
          return: async () => {
            returned = true
            return { value: undefined, done: true }
          }
        }
      }
    }
    const controller = new AbortController()
    const reading = drain(abortableStream(stalled, controller.signal))
    controller.abort(new Error('deadline'))
    await assert.rejects(reading, /deadline/)
    assert.equal(returned, true)
  })

  it('passes a source through', async () => {
    async function* source() {
      yield new Uint8Array(3)
      yield new Uint8Array(2)
    }
    assert.equal(await drain(abortableStream(source(), new AbortController().signal)), 5)
  })
})
