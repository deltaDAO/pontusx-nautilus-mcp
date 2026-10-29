/**
 * Fetching a download from a node, which may be hostile: an overall timeout, a byte cap and
 * same-origin redirects only (at most `MAX_REDIRECTS`), so a node can neither hold the
 * single-writer job queue nor point the gateway at another host (SSRF).
 */

export class DownloadError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'DownloadError'
  }
}

export const MAX_REDIRECTS = 3
const GIB = 1024 ** 3

export interface DownloadLimits {
  timeoutMs: number
  maxBytes: number
}

/** `DOWNLOAD_TIMEOUT_SECONDS` (default 600) and `MAX_DOWNLOAD_BYTES` (default 5 GiB). */
export function downloadLimits(env: Record<string, string | undefined> = process.env): DownloadLimits {
  const positive = (value: string | undefined, fallback: number) => {
    const parsed = Number(value)
    return value !== undefined && value.trim() !== '' && Number.isSafeInteger(parsed) && parsed > 0 ? parsed : fallback
  }
  return {
    timeoutMs: positive(env.DOWNLOAD_TIMEOUT_SECONDS, 600) * 1000,
    maxBytes: positive(env.MAX_DOWNLOAD_BYTES, 5 * GIB)
  }
}

/** The cap for one download: the configured one, or the size the asset declares when smaller. */
export function effectiveMaxBytes(configured: number, declared: unknown): number {
  const size = typeof declared === 'string' && /^\d{1,16}$/.test(declared) ? Number(declared) : declared
  return typeof size === 'number' && Number.isSafeInteger(size) && size >= 0 && size < configured ? size : configured
}

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308])

/**
 * The URL to follow for a redirect `location` from `current`, or a DownloadError when it
 * leaves `origin` (scheme, host and port of the first URL).
 */
export function sameOriginRedirect(current: string, location: string | null, origin: string): URL {
  if (!location) throw new DownloadError('the node answered with a redirect without a location')
  let next: URL
  try {
    next = new URL(location, current)
  } catch {
    throw new DownloadError('the node answered with an invalid redirect')
  }
  if (next.origin !== origin) throw new DownloadError('the node redirected the download to another origin; refused')
  return next
}

/**
 * GETs `url`, following at most `maxRedirects` redirects within its origin. The caller's
 * `signal` covers the request and the body.
 */
export async function fetchSameOrigin(
  url: string,
  options: { signal: AbortSignal; maxRedirects?: number; fetchImpl?: typeof fetch }
): Promise<Response> {
  const fetchImpl = options.fetchImpl ?? fetch
  const maxRedirects = options.maxRedirects ?? MAX_REDIRECTS
  const origin = new URL(url).origin
  let current = url
  for (let hop = 0; ; hop++) {
    const response = await fetchImpl(current, { redirect: 'manual', signal: options.signal })
    if (!REDIRECT_STATUSES.has(response.status)) return response
    await response.body?.cancel().catch(() => undefined)
    if (hop >= maxRedirects) throw new DownloadError(`the node redirected the download more than ${maxRedirects} times`)
    current = sameOriginRedirect(current, response.headers.get('location'), origin).toString()
  }
}

/** Passes `source` through, erroring the stream once more than `maxBytes` went through. */
export function limitBytes(source: ReadableStream<Uint8Array>, maxBytes: number): ReadableStream<Uint8Array> {
  let total = 0
  return source.pipeThrough(
    new TransformStream<Uint8Array, Uint8Array>({
      transform(chunk, controller) {
        total += chunk.byteLength
        if (total > maxBytes) {
          controller.error(new DownloadError(`the download is larger than the limit of ${maxBytes} bytes`))
          return
        }
        controller.enqueue(chunk)
      }
    })
  )
}

/** Refuses a response whose declared `Content-Length` is already over the cap. */
export function assertContentLength(header: string | null, maxBytes: number): void {
  if (!header || !/^\d+$/.test(header.trim())) return
  if (Number(header.trim()) > maxBytes)
    throw new DownloadError(`the download is ${header.trim()} bytes, more than the limit of ${maxBytes} bytes`)
}

/** An async iterable as a web ReadableStream that stops (and closes the source) when `signal` aborts. */
export function abortableStream(source: AsyncIterable<Uint8Array>, signal: AbortSignal): ReadableStream<Uint8Array> {
  const iterator = source[Symbol.asyncIterator]()
  const aborted = new Promise<never>((_, reject) => {
    const fail = () => reject(signal.reason ?? new DownloadError('aborted'))
    if (signal.aborted) fail()
    else signal.addEventListener('abort', fail, { once: true })
  })
  aborted.catch(() => undefined)
  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      try {
        const { value, done } = await Promise.race([iterator.next(), aborted])
        if (done) controller.close()
        else controller.enqueue(value)
      } catch (error) {
        void Promise.resolve(iterator.return?.()).catch(() => undefined)
        controller.error(error)
      }
    },
    async cancel() {
      await iterator.return?.()
    }
  })
}
