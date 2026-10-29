/**
 * A minimal reader for WebDAV `207 Multi-Status` answers to the PROPFIND the gateway sends.
 * No XML library: the answer's shape is fixed by RFC 4918 and the few properties asked for,
 * and the reader only needs `<response>` blocks, their `<href>` and the properties of the
 * `200` `<propstat>`. Namespace prefixes are ignored (`d:`, `D:` or none), so it does not
 * depend on how the server names `DAV:`.
 */

export const PROPFIND_BODY = `<?xml version="1.0" encoding="UTF-8"?>
<d:propfind xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns" xmlns:nc="http://nextcloud.org/ns">
  <d:prop>
    <d:resourcetype/>
    <d:getcontentlength/>
    <d:getcontenttype/>
    <d:getlastmodified/>
    <oc:fileid/>
    <oc:size/>
  </d:prop>
</d:propfind>`

export interface DavResource {
  /** The decoded path of `<href>` (percent-decoding applied), as the server sent it. */
  href: string
  isCollection: boolean
  contentLength?: number
  contentType?: string
  lastModified?: string
  fileId?: string
  /** `oc:size`: for a folder, the size of its content. */
  size?: number
}

const MAX_RESPONSES = 10_000

/** Elements named `local` in any (or no) namespace prefix, with their inner XML. */
function elements(xml: string, local: string): string[] {
  const pattern = new RegExp(
    `<(?:[A-Za-z_][\\w.-]*:)?${local}(?:\\s[^>]*)?>([\\s\\S]*?)</(?:[A-Za-z_][\\w.-]*:)?${local}\\s*>`,
    'g'
  )
  const out: string[] = []
  for (const match of xml.matchAll(pattern)) {
    out.push(match[1])
    if (out.length > MAX_RESPONSES) break
  }
  return out
}

function first(xml: string, local: string): string | undefined {
  const [value] = elements(xml, local)
  return value === undefined ? undefined : decodeXmlText(value).trim()
}

function hasElement(xml: string, local: string): boolean {
  return new RegExp(`<(?:[A-Za-z_][\\w.-]*:)?${local}(?:\\s[^>]*)?/?>`).test(xml)
}

/** XML entities and character references; CDATA sections are unwrapped. */
export function decodeXmlText(text: string): string {
  return text
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/&(#x[0-9a-fA-F]+|#\d+|amp|lt|gt|quot|apos);/g, (_m, entity: string) => {
      switch (entity) {
        case 'amp':
          return '&'
        case 'lt':
          return '<'
        case 'gt':
          return '>'
        case 'quot':
          return '"'
        case 'apos':
          return "'"
        default: {
          const code = entity.startsWith('#x') ? parseInt(entity.slice(2), 16) : parseInt(entity.slice(1), 10)
          return Number.isFinite(code) && code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : ''
        }
      }
    })
}

function toNumber(value: string | undefined): number | undefined {
  if (value === undefined || value === '') return undefined
  const parsed = Number(value)
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : undefined
}

function decodeHref(href: string): string {
  // An href is a URL path (or an absolute URL); decode segment by segment so a malformed
  // escape in one segment does not lose the whole entry.
  let path = href
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(path)) {
    try {
      path = new URL(path).pathname
    } catch {
      return ''
    }
  }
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

/** Parses a multistatus answer. Properties come only from the `200 OK` propstat. */
export function parseMultistatus(xml: string): DavResource[] {
  const resources: DavResource[] = []
  for (const response of elements(xml, 'response')) {
    const rawHref = first(response, 'href')
    if (!rawHref) continue

    const okProps = elements(response, 'propstat')
      .filter((propstat) => /\s200\s/.test(` ${first(propstat, 'status') ?? ''} `))
      .map((propstat) => elements(propstat, 'prop').join(''))
      .join('')

    const resourceType = elements(okProps, 'resourcetype').join('')
    resources.push({
      href: decodeHref(rawHref),
      isCollection: hasElement(resourceType, 'collection'),
      contentLength: toNumber(first(okProps, 'getcontentlength')),
      contentType: first(okProps, 'getcontenttype') || undefined,
      lastModified: first(okProps, 'getlastmodified') || undefined,
      fileId: first(okProps, 'fileid') || undefined,
      size: toNumber(first(okProps, 'size'))
    })
  }
  return resources
}
