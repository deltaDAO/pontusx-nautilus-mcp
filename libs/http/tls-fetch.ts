import { readFileSync } from 'node:fs'
import { Agent, fetch as undiciFetch } from 'undici'

export interface MtlsFiles {
  cert?: string
  key?: string
  ca?: string
}

/**
 * A `fetch` that presents a client certificate and trusts only `ca` for the server.
 * Without files it is the global fetch (development).
 */
export function createFetch(files: MtlsFiles = {}, timeoutMs = 200_000): typeof fetch {
  if (!files.cert && !files.key && !files.ca) return globalThis.fetch.bind(globalThis)

  const dispatcher = new Agent({
    connect: {
      cert: files.cert ? readFileSync(files.cert) : undefined,
      key: files.key ? readFileSync(files.key) : undefined,
      ca: files.ca ? readFileSync(files.ca) : undefined,
      rejectUnauthorized: true
    },
    headersTimeout: timeoutMs,
    bodyTimeout: timeoutMs
  })

  return ((input: Parameters<typeof fetch>[0], init?: RequestInit) =>
    undiciFetch(input as never, { ...(init as object), dispatcher } as never)) as unknown as typeof fetch
}
