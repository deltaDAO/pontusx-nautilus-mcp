import { createHash, randomBytes } from 'node:crypto'
import { Inject, Injectable } from '@nestjs/common'
import {
  GATEWAY_CONFIG,
  type GatewayConfig,
  type NextcloudEntry,
  type NextcloudService,
  type NextcloudShare,
  SECRET_REGISTRY,
  type SecretRegistry
} from '../../contracts.js'
import {
  encodeSegments,
  folderSegments,
  inboxUserSegment,
  joinSegments,
  NextcloudPathError,
  numberedName,
  relativeSegments,
  sanitizeFileName
} from './paths.js'
import { type DavResource, PROPFIND_BODY, parseMultistatus } from './webdav.js'

export class NextcloudError extends Error {
  readonly status?: number

  constructor(message: string, status?: number) {
    super(`[nextcloud] ${message}`)
    this.name = 'NextcloudError'
    this.status = status
  }
}

/** Metadata calls. */
const METADATA_TIMEOUT_MS = 30_000
/** The whole inbox upload (env `NEXTCLOUD_UPLOAD_TIMEOUT_SECONDS`, default 900). */
const UPLOAD_TIMEOUT_MS = secondsFromEnv('NEXTCLOUD_UPLOAD_TIMEOUT_SECONDS', 900) * 1000
const MAX_NUMBERED_ATTEMPTS = 100
const SHARE_TOKEN = /^[A-Za-z0-9]{6,64}$/
const SHARE_ID = /^\d{1,20}$/

/**
 * Nextcloud through one service account (`NEXTCLOUD_USER`, app password), which owns the
 * publish group folder and the inbox. The app password stays in this class: it is
 * registered with the output guard and only ever sent as a Basic `Authorization` header to
 * `NEXTCLOUD_URL`, with redirects refused so it cannot follow one elsewhere.
 *
 * Every path from outside is checked by `paths.ts`, and every result path is relative to
 * the publish folder (or the inbox).
 */
@Injectable()
export class NextcloudClient implements NextcloudService {
  private readonly baseUrl: string
  private readonly user: string
  private readonly authorization: string
  private readonly publishFolder: string[]
  private readonly inboxFolder: string[]
  private readonly fetchImpl: typeof fetch

  constructor(
    @Inject(GATEWAY_CONFIG) config: GatewayConfig,
    @Inject(SECRET_REGISTRY) private readonly registry: SecretRegistry
  ) {
    this.baseUrl = config.NEXTCLOUD_URL.replace(/\/+$/, '')
    this.user = config.NEXTCLOUD_USER
    registry.register(config.NEXTCLOUD_APP_PASSWORD)
    registry.register(`${config.NEXTCLOUD_USER}:${config.NEXTCLOUD_APP_PASSWORD}`)
    this.authorization = `Basic ${Buffer.from(`${config.NEXTCLOUD_USER}:${config.NEXTCLOUD_APP_PASSWORD}`).toString('base64')}`
    this.publishFolder = folderSegments(config.NEXTCLOUD_PUBLISH_FOLDER)
    this.inboxFolder = folderSegments(config.NEXTCLOUD_INBOX_FOLDER)
    this.fetchImpl = globalThis.fetch.bind(globalThis)
  }

  // #region NextcloudService

  async listPublishFolder(relativePath?: string): Promise<NextcloudEntry[]> {
    const segments = relativeSegments(relativePath)
    const resources = await this.propfind([...this.publishFolder, ...segments], '1')
    const self = joinSegments(segments)
    const entries = resources
      .map((resource) => this.toEntry(resource, this.publishFolder))
      .filter((entry): entry is NextcloudEntry => !!entry && entry.path !== self)
    return entries.sort((a, b) =>
      a.type === b.type ? a.name.localeCompare(b.name) : a.type === 'folder' ? -1 : 1
    )
  }

  async statPublishFile(relativePath: string): Promise<NextcloudEntry> {
    const segments = relativeSegments(relativePath)
    if (!segments.length) throw new NextcloudPathError('a file path is required')
    const [resource] = await this.propfind([...this.publishFolder, ...segments], '0')
    const entry = resource && this.toEntry(resource, this.publishFolder)
    if (!entry) throw new NextcloudError(`not found in the publish folder: ${joinSegments(segments)}`, 404)
    return entry
  }

  async sha256(relativePath: string): Promise<string> {
    const segments = relativeSegments(relativePath)
    if (!segments.length) throw new NextcloudPathError('a file path is required')

    const response = await this.request(this.davUrl([...this.publishFolder, ...segments]), { method: 'GET' }, false)
    if (response.status === 404)
      throw new NextcloudError(`not found in the publish folder: ${joinSegments(segments)}`, 404)
    if (!response.ok || !response.body) {
      await discard(response)
      throw new NextcloudError(`download of ${joinSegments(segments)} failed (HTTP ${response.status})`, response.status)
    }

    const hash = createHash('sha256')
    const reader = response.body.getReader()
    for (;;) {
      const { done, value } = await reader.read()
      if (done) break
      hash.update(value)
    }
    return hash.digest('hex')
  }

  /**
   * Creates a read-only public link share (`shareType=3`, `permissions=1`) on one file of
   * the publish folder, protected by `password` and expiring on `expiresAt`'s UTC date.
   *
   * The returned `url` is the share's public WebDAV endpoint, to be fetched with Basic
   * `<token>:<password>`. SPIKE (a), open: whether ocean-node can fetch it from a `url` file
   * object that carries only an `Authorization` header (no credentials in the URL), and
   * whether a single-file share answers a GET on `/public.php/dav/files/<token>` itself or
   * needs the file name appended. Nextcloud < 29 only has `/public.php/webdav/`, with the
   * same Basic auth. See docs/agent-architecture.md §1.4 and §6.
   */
  async createShare(relativePath: string, password: string, expiresAt: Date, label: string): Promise<NextcloudShare> {
    const segments = relativeSegments(relativePath)
    const entry = await this.statPublishFile(relativePath)
    if (entry.type !== 'file') throw new NextcloudError('only a single file can be shared, not a folder')
    if (!password) throw new NextcloudError('a share password is required')
    if (!(expiresAt instanceof Date) || Number.isNaN(expiresAt.getTime()) || expiresAt.getTime() <= Date.now())
      throw new NextcloudError('the share expiry must be in the future')

    // Registered before it is sent anywhere, so no error or result can carry it.
    this.registry.register(password)

    const expireDate = expiresAt.toISOString().slice(0, 10)
    const form = new URLSearchParams({
      path: `/${joinSegments([...this.publishFolder, ...segments])}`,
      shareType: '3',
      permissions: '1',
      password,
      expireDate,
      label: label.replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, 255)
    })

    const response = await this.request(
      `${this.baseUrl}/ocs/v2.php/apps/files_sharing/api/v1/shares?format=json`,
      {
        method: 'POST',
        headers: { 'OCS-APIRequest': 'true', 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
        body: form.toString()
      }
    )
    const ocs = await readOcs(response, 'creating the share')
    const data = (ocs ?? {}) as { id?: unknown; token?: unknown; expiration?: unknown }

    const shareId = String(data.id ?? '')
    const token = String(data.token ?? '')
    if (!SHARE_ID.test(shareId) || !SHARE_TOKEN.test(token))
      throw new NextcloudError('Nextcloud answered the share request without a valid share id and token')

    // Nextcloud stores the date only ("YYYY-MM-DD 00:00:00", server time zone).
    const confirmed = typeof data.expiration === 'string' && /^\d{4}-\d{2}-\d{2}/.test(data.expiration)
      ? data.expiration.slice(0, 10)
      : expireDate

    return {
      shareId,
      authUser: token,
      url: `${this.baseUrl}/public.php/dav/files/${token}`,
      expiresAt: new Date(`${confirmed}T00:00:00.000Z`).toISOString()
    }
  }

  /** Deletes a share. A share that is already gone counts as deleted. */
  async deleteShare(shareId: string): Promise<void> {
    if (!SHARE_ID.test(shareId)) throw new NextcloudError('invalid share id')
    const response = await this.request(
      `${this.baseUrl}/ocs/v2.php/apps/files_sharing/api/v1/shares/${shareId}?format=json`,
      { method: 'DELETE', headers: { 'OCS-APIRequest': 'true', Accept: 'application/json' } }
    )
    if (response.status === 404) {
      await discard(response)
      return
    }
    await readOcs(response, 'deleting the share', [404])
  }

  /**
   * Stores `body` as `<inbox>/<username>/<fileName>` without ever overwriting.
   *
   * The body is uploaded once, to a random temporary name in the user's inbox folder
   * (`PUT` with `If-None-Match: *`), and then moved to its final name with `Overwrite: F`;
   * a `412` from the move means the name is taken, and the next of `name-1.ext`,
   * `name-2.ext`, ... is tried. That way a stream body is read once and never buffered.
   *
   * Returns the path as the user sees it in Nextcloud: `<inbox folder>/<username>/<name>`.
   */
  async deliverToInbox(
    username: string,
    fileName: string,
    body: ReadableStream<Uint8Array> | Uint8Array,
    options: { signal?: AbortSignal } = {}
  ): Promise<string> {
    const userFolder = [...this.inboxFolder, inboxUserSegment(username)]
    const name = sanitizeFileName(fileName)

    await this.ensureFolders(userFolder)

    const tempName = `.nautilus-upload-${randomBytes(12).toString('hex')}`
    const tempUrl = this.davUrl([...userFolder, tempName])
    // A stalled upload (or a source that stops sending) must not hold the job queue.
    const timeout = AbortSignal.timeout(UPLOAD_TIMEOUT_MS)
    const signal = options.signal ? AbortSignal.any([options.signal, timeout]) : timeout
    let put: Response
    try {
      put = await this.request(
        tempUrl,
        {
          method: 'PUT',
          headers: { 'If-None-Match': '*', 'Content-Type': 'application/octet-stream' },
          body: body as BodyInit,
          signal,
          ...(body instanceof Uint8Array ? {} : { duplex: 'half' })
        } as RequestInit,
        false
      )
    } catch (error) {
      // A partial temporary file may be left behind; remove it.
      await this.request(tempUrl, { method: 'DELETE' })
        .then(discard)
        .catch(() => undefined)
      if (timeout.aborted) throw new NextcloudError(`upload into the inbox timed out after ${UPLOAD_TIMEOUT_MS / 1000} s`)
      throw error
    }
    await discard(put)
    if (put.status !== 201 && put.status !== 204)
      throw new NextcloudError(`upload into the inbox failed (HTTP ${put.status})`, put.status)

    try {
      for (let attempt = 0; attempt < MAX_NUMBERED_ATTEMPTS; attempt++) {
        const candidate = numberedName(name, attempt)
        const move = await this.request(tempUrl, {
          method: 'MOVE',
          headers: { Destination: this.davUrl([...userFolder, candidate]), Overwrite: 'F' }
        })
        await discard(move)
        if (move.status === 201 || move.status === 204) return joinSegments([...userFolder, candidate])
        if (move.status !== 412)
          throw new NextcloudError(`storing the file in the inbox failed (HTTP ${move.status})`, move.status)
      }
      throw new NextcloudError(`no free file name for ${name} in the inbox after ${MAX_NUMBERED_ATTEMPTS} attempts`)
    } catch (error) {
      await this.request(tempUrl, { method: 'DELETE' })
        .then(discard)
        .catch(() => undefined)
      throw error
    }
  }

  async health(): Promise<{ ok: boolean; detail: string }> {
    const checks: string[] = []
    let ok = true
    for (const [label, folder] of [
      ['publish folder', this.publishFolder],
      ['inbox folder', this.inboxFolder]
    ] as const) {
      try {
        const response = await this.request(this.davUrl(folder), {
          method: 'PROPFIND',
          headers: { Depth: '0', 'Content-Type': 'application/xml; charset=utf-8' },
          body: PROPFIND_BODY
        })
        await discard(response)
        if (response.status === 207) checks.push(`${label} reachable`)
        else {
          ok = false
          checks.push(`${label}: HTTP ${response.status}`)
        }
      } catch (error) {
        ok = false
        checks.push(`${label}: ${error instanceof Error ? error.message : String(error)}`)
      }
    }
    return { ok, detail: checks.join('; ') }
  }

  // #endregion

  // #region helpers

  private davRoot(): string {
    return `${this.baseUrl}/remote.php/dav/files/${encodeURIComponent(this.user)}`
  }

  private davUrl(segments: readonly string[]): string {
    return `${this.davRoot()}${encodeSegments(segments)}`
  }

  private async propfind(segments: readonly string[], depth: '0' | '1'): Promise<DavResource[]> {
    const response = await this.request(this.davUrl(segments), {
      method: 'PROPFIND',
      headers: { Depth: depth, 'Content-Type': 'application/xml; charset=utf-8' },
      body: PROPFIND_BODY
    })
    if (response.status === 404) {
      await discard(response)
      throw new NextcloudError(`not found: ${this.displayPath(segments)}`, 404)
    }
    if (response.status !== 207) {
      await discard(response)
      throw new NextcloudError(`listing ${this.displayPath(segments)} failed (HTTP ${response.status})`, response.status)
    }
    return parseMultistatus(await response.text())
  }

  /** A path for error messages: relative to the publish folder when it is under it. */
  private displayPath(segments: readonly string[]): string {
    const underPublish = this.publishFolder.every((segment, index) => segments[index] === segment)
    return underPublish ? joinSegments(segments.slice(this.publishFolder.length)) || '.' : joinSegments(segments)
  }

  /**
   * Maps a WebDAV resource to an entry relative to `root`. Resources outside `root`, and
   * names that would not pass the path checks, are dropped.
   */
  private toEntry(resource: DavResource, root: readonly string[]): NextcloudEntry | undefined {
    const davPath = new URL(`${this.davRoot()}/`).pathname
    const prefix = decodeURIComponentSafe(davPath).replace(/\/+$/, '')
    const href = resource.href.replace(/\/+$/, '')
    if (!href.startsWith(`${prefix}/`)) return undefined

    const segments = href.slice(prefix.length + 1).split('/')
    if (!root.every((segment, index) => segments[index] === segment)) return undefined
    const relative = segments.slice(root.length)

    let checked: string[]
    try {
      checked = relativeSegments(joinSegments(relative))
    } catch {
      return undefined
    }
    if (checked.length !== relative.length) return undefined

    const type = resource.isCollection ? 'folder' : 'file'
    return {
      path: joinSegments(checked),
      name: checked.at(-1) ?? '',
      type,
      size: type === 'file' ? (resource.contentLength ?? resource.size) : resource.size,
      contentType: type === 'file' ? resource.contentType : undefined,
      modified: toIso(resource.lastModified),
      fileId: resource.fileId
    }
  }

  private async ensureFolders(segments: readonly string[]): Promise<void> {
    for (let depth = 1; depth <= segments.length; depth++) {
      const response = await this.request(this.davUrl(segments.slice(0, depth)), { method: 'MKCOL' })
      await discard(response)
      // 201 created, 405 already exists.
      if (response.status !== 201 && response.status !== 405)
        throw new NextcloudError(
          `creating the inbox folder ${joinSegments(segments.slice(0, depth))} failed (HTTP ${response.status})`,
          response.status
        )
    }
  }

  /**
   * One authenticated request to `NEXTCLOUD_URL`. Redirects are refused (the Basic header
   * must not follow one), and errors name the operation, never the header.
   */
  private async request(url: string, init: RequestInit, withTimeout = true): Promise<Response> {
    if (!url.startsWith(`${this.baseUrl}/`)) throw new NextcloudError('refusing a request outside NEXTCLOUD_URL')
    try {
      return await this.fetchImpl(url, {
        ...init,
        redirect: 'error',
        headers: { ...(init.headers as Record<string, string> | undefined), Authorization: this.authorization },
        ...(withTimeout ? { signal: AbortSignal.timeout(METADATA_TIMEOUT_MS) } : {})
      })
    } catch (error) {
      const reason = error instanceof Error ? error.message : String(error)
      throw new NextcloudError(`${init.method ?? 'GET'} request failed: ${reason.slice(0, 200)}`)
    }
  }

  // #endregion
}

async function discard(response: Response): Promise<void> {
  try {
    await response.body?.cancel()
  } catch {
    // ignore
  }
}

/**
 * Reads an OCS v2 JSON answer. Throws with the OCS status and a bounded message (the
 * message never contains the password; the output guard redacts it anyway).
 */
async function readOcs(response: Response, operation: string, okStatuses: number[] = []): Promise<unknown> {
  const text = await response.text()
  let parsed: { ocs?: { meta?: { statuscode?: unknown; message?: unknown }; data?: unknown } } | undefined
  try {
    parsed = JSON.parse(text)
  } catch {
    parsed = undefined
  }
  const meta = parsed?.ocs?.meta
  const statusCode = typeof meta?.statuscode === 'number' ? meta.statuscode : response.status
  if (response.ok && (statusCode === 200 || statusCode === 100 || okStatuses.includes(statusCode)))
    return parsed?.ocs?.data
  const message =
    typeof meta?.message === 'string' && meta.message.trim()
      ? meta.message.replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, 200)
      : `HTTP ${response.status}`
  throw new NextcloudError(`${operation} failed: ${message}`, response.status)
}

function decodeURIComponentSafe(path: string): string {
  return path
    .split('/')
    .map((segment) => {
      try {
        return decodeURIComponent(segment)
      } catch {
        return segment
      }
    })
    .join('/')
}

function toIso(httpDate: string | undefined): string | undefined {
  if (!httpDate) return undefined
  const time = Date.parse(httpDate)
  return Number.isNaN(time) ? undefined : new Date(time).toISOString()
}

function secondsFromEnv(name: string, fallback: number): number {
  const value = Number(process.env[name])
  return Number.isFinite(value) && value > 0 ? value : fallback
}
