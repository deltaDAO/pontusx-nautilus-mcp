import type { getMetadata } from '@deltadao/nautilus'
import type { EditInput } from './ocean.schemas.js'

export const cc0LegalCode = 'https://creativecommons.org/publicdomain/zero/1.0/legalcode.txt'
export const cc0Details = {
  fileType: 'text/plain',
  sha256: 'a2010f343487d3f7618affe54f789f5487602331c0a8d03f49e9a7c547cf0499'
}

export function withLicenseDocument(
  current: ReturnType<typeof getMetadata>['license'] | string | undefined,
  url: string,
  details: NonNullable<EditInput['licenseDocumentDetails']>
) {
  const license = typeof current === 'string' ? { name: current } : current
  const documents = license?.licenseDocuments ?? []
  const document = {
    name: new URL(url).pathname.split('/').pop() || 'License',
    ...details,
    mirrors: [{ type: 'url', url, method: 'GET' }]
  }
  const exists = documents.some(doc => doc.mirrors.some(mirror => mirror.url === url))
  const licenseDocuments = exists ? documents.map(doc =>
    doc.mirrors.some(mirror => mirror.url === url) ? { ...doc, ...details } : doc
  ) : [...documents, document]
  return { ...license, name: license?.name || url, licenseDocuments }
}
