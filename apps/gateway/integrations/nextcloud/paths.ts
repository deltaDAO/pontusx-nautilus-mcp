import { posix } from 'node:path'

/**
 * Path handling for everything the gateway sends to Nextcloud. Paths arrive from the agent
 * (`nextcloud_browse`, `publish_asset`) and from Keycloak (usernames), so they are treated
 * as hostile: no `..`, no absolute paths, no NUL or control characters, no backslashes.
 * The result is normalised and checked again to stay under its root folder.
 */

export class NextcloudPathError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'NextcloudPathError'
  }
}

const MAX_PATH_LENGTH = 1024
const MAX_SEGMENT_LENGTH = 255
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f]/

/**
 * Splits a configured folder (`NEXTCLOUD_PUBLISH_FOLDER`, `NEXTCLOUD_INBOX_FOLDER`) into
 * segments. Configuration is trusted more than agent input, but gets the same checks.
 */
export function folderSegments(folder: string): string[] {
  const segments = relativeSegments(folder.replace(/^\/+|\/+$/g, ''))
  if (!segments.length) throw new NextcloudPathError('the configured Nextcloud folder is empty')
  return segments
}

/**
 * The segments of `input`, a path relative to a root folder. Throws on anything that could
 * leave the root. `''` and `'.'` are the root itself (no segments).
 */
export function relativeSegments(input: string | undefined): string[] {
  const value = input ?? ''
  if (typeof value !== 'string') throw new NextcloudPathError('the path must be a string')
  if (value.length > MAX_PATH_LENGTH) throw new NextcloudPathError('the path is too long')
  if (value.includes('\0') || CONTROL.test(value))
    throw new NextcloudPathError('the path contains control characters')
  if (value.includes('\\')) throw new NextcloudPathError('the path contains a backslash')
  if (value.startsWith('/') || /^[a-z][a-z0-9+.-]*:/i.test(value))
    throw new NextcloudPathError('the path must be relative to the folder')

  const raw = value.split('/')
  if (raw.some((segment) => segment === '..')) throw new NextcloudPathError('the path must not contain ..')

  // Normalise, then verify the result is still under the root.
  const root = '/__root__'
  const joined = posix.normalize(posix.join(root, value))
  if (joined !== root && !joined.startsWith(`${root}/`))
    throw new NextcloudPathError('the path leaves the folder')

  const segments = joined
    .slice(root.length)
    .split('/')
    .filter((segment) => segment !== '' && segment !== '.')
  for (const segment of segments) {
    if (segment === '..') throw new NextcloudPathError('the path must not contain ..')
    if (segment.length > MAX_SEGMENT_LENGTH) throw new NextcloudPathError('a path segment is too long')
  }
  return segments
}

/** The display form of segments: `a/b/c`, never with a leading slash. */
export function joinSegments(segments: readonly string[]): string {
  return segments.join('/')
}

/** URL path of segments, each percent-encoded, with a leading slash. */
export function encodeSegments(segments: readonly string[]): string {
  return segments.map((segment) => `/${encodeURIComponent(segment)}`).join('')
}

const USERNAME = /^[A-Za-z0-9][A-Za-z0-9._@+-]{0,127}$/

/**
 * A Keycloak username as an inbox folder name. Rejected rather than rewritten: mapping two
 * usernames onto one folder would deliver one user's files to another.
 */
export function inboxUserSegment(username: string): string {
  if (!USERNAME.test(username) || username.includes('..'))
    throw new NextcloudPathError('the username cannot be used as an inbox folder name')
  return username
}

const FORBIDDEN_NAME_CHARS = /[<>:"/\\|?*]/g
const MAX_FILE_NAME_LENGTH = 200

/**
 * A file name safe to store in an inbox. Path separators and characters Nextcloud or
 * Windows clients refuse are replaced, control characters dropped, leading dots and spaces
 * removed (no hidden files, no `.htaccess`, no `..`), and the length bounded with the
 * extension kept. Never empty.
 */
export function sanitizeFileName(input: string): string {
  let name = String(input ?? '')
    .normalize('NFC')
    .replace(/[\u0000-\u001f\u007f]/g, '')
    .replace(FORBIDDEN_NAME_CHARS, '_')
    .replace(/\s+/g, ' ')
    .trim()
    .replace(/^[.\s]+/, '')
    .replace(/[.\s]+$/, '')

  // Nextcloud treats `*.part` as an upload in progress.
  if (/\.part$/i.test(name)) name = `${name.slice(0, -'.part'.length)}_part`

  if (name.length > MAX_FILE_NAME_LENGTH) {
    const { base, ext } = splitExtension(name)
    const keep = ext.length < 20 ? ext : ''
    name = `${base.slice(0, MAX_FILE_NAME_LENGTH - keep.length)}${keep}`
  }
  return name || 'download'
}

/** `report.tar.gz` -> `report.tar` + `.gz`; a leading dot is not an extension. */
export function splitExtension(name: string): { base: string; ext: string } {
  const dot = name.lastIndexOf('.')
  if (dot <= 0 || dot === name.length - 1) return { base: name, ext: '' }
  return { base: name.slice(0, dot), ext: name.slice(dot) }
}

/** `name-1.ext`, `name-2.ext`, ... for the n-th attempt (0 is the name itself). */
export function numberedName(name: string, attempt: number): string {
  if (attempt === 0) return name
  const { base, ext } = splitExtension(name)
  return `${base}-${attempt}${ext}`
}
