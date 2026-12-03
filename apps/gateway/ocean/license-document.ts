import type { getMetadata } from '@deltadao/nautilus'
import { OceanToolError } from './ocean-helpers.js'
import type { EditInput } from './ocean.schemas.js'

export const cc0LegalCode = 'https://creativecommons.org/publicdomain/zero/1.0/legalcode.txt'
export const cc0Details = {
  fileType: 'text/plain',
  sha256: 'a2010f343487d3f7618affe54f789f5487602331c0a8d03f49e9a7c547cf0499'
}

type License = ReturnType<typeof getMetadata>['license'] | string | undefined

export function withLicenseDocument(
  current: License,
  url: string,
  details: NonNullable<EditInput['licenseDocumentDetails']>
) {
  const license = typeof current === 'string' ? { name: current } : current
  const documents = license?.licenseDocuments ?? []
  const document = {
    name: fileName(url),
    ...details,
    mirrors: [{ type: 'url', url, method: 'GET' }]
  }
  // Documents come from the indexer, so do not assume every one carries mirrors.
  const hasUrl = (doc: (typeof documents)[number]) => doc?.mirrors?.some(mirror => mirror?.url === url) ?? false
  const licenseDocuments = documents.some(hasUrl)
    ? documents.map(doc => hasUrl(doc) ? { ...doc, ...details } : doc)
    : [...documents, document]
  return { ...license, name: license?.name || url, licenseDocuments }
}

/**
 * The license an edit_asset call writes, or undefined when it leaves the license alone.
 * A rename keeps the attached documents. A document URL adds or updates one and is
 * named by `license` when both are given.
 */
export function editedLicense(current: License, input: Pick<EditInput, 'license' | 'licenseDocumentUrl' | 'licenseDocumentDetails'>) {
  if (input.licenseDocumentUrl) {
    const details = input.licenseDocumentDetails ?? (input.licenseDocumentUrl === cc0LegalCode ? cc0Details : undefined)
    if (!details) throw new OceanToolError('supply the license document SHA-256 and file type')
    const license = withLicenseDocument(current, input.licenseDocumentUrl, details)
    return input.license ? { ...license, name: input.license } : license
  }
  if (!input.license) return undefined
  return current && typeof current === 'object' ? { ...current, name: input.license } : input.license
}

function fileName(url: string): string {
  const last = new URL(url).pathname.split('/').pop() || ''
  try {
    return decodeURIComponent(last) || 'License'
  } catch {
    return last || 'License'
  }
}
