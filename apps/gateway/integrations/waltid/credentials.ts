import type { CredentialSummary } from '../../contracts.js'

/**
 * Reads credential metadata in memory. A wallet credential's `document` is the raw VC (a
 * JWT for `jwt_vc_json` / `vc+jwt`, `jwt~disclosures` for SD-JWT, JSON for `ldp_vc`); only
 * the metadata below ever leaves this file, never the document or the JWT.
 */

type Json = Record<string, unknown>

const isObject = (value: unknown): value is Json => !!value && typeof value === 'object' && !Array.isArray(value)

/** The payload of a compact JWS/JWT, without verifying it. `undefined` if it is not one. */
export function decodeJwtPayload(token: string): Json | undefined {
  const compact = token.trim().split('~')[0]
  const parts = compact.split('.')
  if (parts.length !== 3 || !parts.every((part) => /^[A-Za-z0-9_-]*$/.test(part))) return undefined
  try {
    const payload: unknown = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'))
    return isObject(payload) ? payload : undefined
  } catch {
    return undefined
  }
}

function epochToIso(value: unknown): string | undefined {
  return typeof value === 'number' && Number.isFinite(value) ? new Date(value * 1000).toISOString() : undefined
}

function dateToIso(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined
  const time = Date.parse(value)
  return Number.isNaN(time) ? undefined : new Date(time).toISOString()
}

function earliest(...values: Array<string | undefined>): string | undefined {
  return values.filter((value): value is string => !!value).sort()[0]
}

function latest(...values: Array<string | undefined>): string | undefined {
  return values
    .filter((value): value is string => !!value)
    .sort()
    .at(-1)
}

function issuerOf(value: unknown): string | undefined {
  if (typeof value === 'string') return value
  if (isObject(value) && typeof value.id === 'string') return value.id
  return undefined
}

function typesOf(value: unknown): string[] {
  return (Array.isArray(value) ? value : [value]).filter((entry): entry is string => typeof entry === 'string')
}

/**
 * Metadata of one wallet credential. The JWT claims (`iss`, `nbf`, `exp`) and the VC's own
 * fields (`issuer`, `validFrom`/`issuanceDate`, `validUntil`/`expirationDate`) are both
 * read; where both give a validity bound the stricter one wins.
 */
export function summarizeCredential(id: string, document: unknown, parsedDocument?: unknown): CredentialSummary {
  let claims: Json | undefined
  let vc: Json | undefined

  if (typeof document === 'string') {
    claims = decodeJwtPayload(document)
    if (claims) vc = isObject(claims.vc) ? claims.vc : claims
    else {
      try {
        const parsed: unknown = JSON.parse(document)
        if (isObject(parsed)) vc = parsed
      } catch {
        // not JSON either
      }
    }
  } else if (isObject(document)) vc = document

  if (!vc && isObject(parsedDocument)) vc = isObject(parsedDocument.vc) ? parsedDocument.vc : parsedDocument

  return {
    id,
    types: typesOf(vc?.type),
    issuer: (typeof claims?.iss === 'string' ? claims.iss : undefined) ?? issuerOf(vc?.issuer),
    validFrom: latest(dateToIso(vc?.validFrom) ?? dateToIso(vc?.issuanceDate), epochToIso(claims?.nbf)),
    validUntil: earliest(dateToIso(vc?.validUntil) ?? dateToIso(vc?.expirationDate), epochToIso(claims?.exp))
  }
}

/** Why a credential may not be used now, or `undefined` if it may. */
export function validityProblem(summary: CredentialSummary, now = Date.now()): string | undefined {
  if (summary.validUntil && Date.parse(summary.validUntil) <= now) return `expired at ${summary.validUntil}`
  if (summary.validFrom && Date.parse(summary.validFrom) > now) return `not valid before ${summary.validFrom}`
  return undefined
}

/** Issuer trust: the issuer DID must be listed exactly (no prefix or host matching). */
export function issuerTrusted(issuer: string | undefined, trustedIssuers: readonly string[]): boolean {
  if (!issuer) return false
  return trustedIssuers.some((trusted) => trusted === issuer)
}
