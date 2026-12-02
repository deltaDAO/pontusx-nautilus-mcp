import { AsyncLocalStorage } from 'node:async_hooks'
import {
  type CredentialChallenge,
  CredentialPresentationError,
  type CredentialSelection,
  type DcqlQuery,
  type WalletApi2CredentialOption,
  type WalletApi2Preview
} from '@deltadao/nautilus'
import { assertTrustedRequest, checkUrl, nodeTrusted, verifierHostTrusted } from './allowlist.js'

/**
 * The gateway's part of a presentation from wallet-api2, around nautilus's
 * `WalletApi2CredentialProvider`: which challenges it answers at all, and what it records.
 * nautilus does the protocol and its own request checks; nothing here talks to a wallet.
 */

export interface PresentationPolicy {
  /** `TRUSTED_NODES`. */
  trustedNodes: readonly string[]
  /** `TRUSTED_VERIFIERS`. */
  trustedVerifiers: readonly string[]
  /** `ALLOW_INSECURE_HTTP`: accept http:// verifier URLs (development only). */
  allowInsecure: boolean
  /** `GAIAX_TRUSTED_ISSUERS`: matches from these issuers are preferred (see `rankMatches`). */
  trustedIssuers: readonly string[]
}

/** One presentation the wallet was asked to submit, recorded before it is submitted. */
export interface PresentationAttempt {
  credentialIds: string[]
  /** Host the presentation is posted to (`response_uri`). */
  verifier: string
  /** The holder DID the wallet presents as, when the preview names it. */
  holderDid?: string
}

/** The challenge being answered and what was submitted for it, per `present()` call. */
export interface PresentationContext {
  challenge: CredentialChallenge
  attempts: PresentationAttempt[]
  /**
   * Writes the audit row of an attempt. `selectCredentials` awaits it before it returns the
   * selection; if it throws, nothing is submitted.
   */
  recordAttempt: (attempt: PresentationAttempt) => Promise<void>
}

/**
 * Per-`present()` scope, so concurrent presentations through the one shared provider are
 * attributed to the challenge that caused them.
 */
export const presentationScope = new AsyncLocalStorage<PresentationContext>()

function deny(message: string): never {
  throw new CredentialPresentationError(message, undefined, 'request-invalid')
}

/**
 * Refuses a challenge before the wallet sees it: a node not on `TRUSTED_NODES`, a protocol
 * other than the native SSI module's OpenID4VP, a request (`request_uri`, a URL client id)
 * or an announced verifier host not on `TRUSTED_VERIFIERS`. Returns the verifier host the
 * request names.
 */
export function guardChallenge(challenge: CredentialChallenge, policy: PresentationPolicy): string {
  const nodeUrl = challenge.node.nodeUri
  if (!nodeTrusted(nodeUrl, policy.trustedNodes))
    deny(`The node ${nodeUrl} is not a trusted node (TRUSTED_NODES); no credentials are presented for it.`)
  if (challenge.protocol !== 'oid4vp')
    deny(
      'The node asks through a policy server. The gateway presents only to nodes with the native SSI module (pontusx-node).'
    )
  if (challenge.verifierHost !== undefined && !verifierHostTrusted(challenge.verifierHost, policy.trustedVerifiers))
    deny(`The node's verifier ${challenge.verifierHost} is not a trusted verifier (TRUSTED_VERIFIERS).`)
  return assertTrustedRequest(challenge.redirectUri, policy.trustedVerifiers, {
    allowInsecure: policy.allowInsecure,
    requireDestination: false
  }).verifier
}

function queryIds(dcql: DcqlQuery | undefined): string[] {
  return (dcql?.credentials ?? []).map((query) => query.id).filter((id): id is string => typeof id === 'string')
}

/**
 * nautilus's default choice, unchanged: for every required combination, the first option
 * the wallet holds credentials for, and the first match of each of its queries. When the
 * preview names no requirements, the node's DCQL query gives them.
 *
 * A copy of the private `defaultSelection` in nautilus 2.0.0-beta.4
 * (`src/identity/WalletApi2Provider.ts`): nautilus calls it only when no
 * `onSelectCredentials` is given, and the gateway needs that hook. Compare it again on every
 * nautilus upgrade, until nautilus exports it.
 */
export function defaultSelection(
  preview: WalletApi2Preview,
  matches: Record<string, WalletApi2CredentialOption[]>,
  dcql: DcqlQuery | undefined
): { selection: CredentialSelection } | { missing: string[][] } {
  let requirements = preview.credentialRequirements ?? []
  if (!requirements.length && dcql)
    requirements = dcql.credential_sets
      ? dcql.credential_sets.filter((set) => set.required !== false)
      : [{ options: [queryIds(dcql)] }]
  const selection: CredentialSelection = Object.create(null)
  const missing: string[][] = []
  for (const requirement of requirements) {
    const option = requirement.options.find((ids) => ids.every((id) => matches[id]?.length))
    if (!option) {
      missing.push(...requirement.options)
      continue
    }
    for (const id of option) selection[id] ??= [matches[id][0].credentialId]
  }
  return missing.length ? { missing } : { selection }
}

type Json = Record<string, unknown>

const isObject = (value: unknown): value is Json => !!value && typeof value === 'object' && !Array.isArray(value)

/** A VC date (`validUntil`, `expirationDate`, ...) or JWT epoch seconds (`exp`, `nbf`) in ms. */
function timeOf(value: unknown, epochSeconds = false): number | undefined {
  if (epochSeconds) return typeof value === 'number' && Number.isFinite(value) ? value * 1000 : undefined
  if (typeof value !== 'string') return undefined
  const time = Date.parse(value)
  return Number.isNaN(time) ? undefined : time
}

/**
 * Whether the credential is outside its validity period now, as far as its data says. The
 * VC's own fields (`validFrom`/`issuanceDate`, `validUntil`/`expirationDate`) and JWT claims
 * (`nbf`, `exp`, with the VC under `vc`) are both read. Unknown validity counts as valid: the
 * verifier checks it anyway (`expiration`, `not_before`).
 */
export function outsideValidity(credentialData: unknown, now = Date.now()): boolean {
  if (!isObject(credentialData)) return false
  const vc = isObject(credentialData.vc) ? credentialData.vc : credentialData
  const until = [
    timeOf(vc.validUntil),
    timeOf(vc.expirationDate),
    timeOf(credentialData.exp, true)
  ].filter((time): time is number => time !== undefined)
  const from = [
    timeOf(vc.validFrom),
    timeOf(vc.issuanceDate),
    timeOf(credentialData.nbf, true)
  ].filter((time): time is number => time !== undefined)
  return until.some((time) => time <= now) || from.some((time) => time > now)
}

/**
 * A string the wallet stored, not verified by anyone (a credential's issuer, id, format),
 * as one short line for the agent and the admin page: control and format characters become
 * spaces, runs of white space one space, and the result is cut to `max` characters with `…`.
 * A cleaned issuer that differs from the stored one no longer matches GAIAX_TRUSTED_ISSUERS.
 */
export function untrustedText(value: string, max: number): string {
  const line = value
    .replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, ' ')
    .replace(/\s+/g, ' ')
    .trim()
  return line.length > max ? `${line.slice(0, max)}…` : line
}

/** What an issuer the wallet stored becomes when it is not a plain DID or https URL. */
export const UNUSUAL_ISSUER = 'unusual issuer omitted'

/** Longest stored issuer passed on as it is. */
const MAX_ISSUER = 200

/**
 * A DID (`did:web:registry.lab.gaia-x.eu:v2`, `did:web:example.com%3A8443:org`, `did:key:z6Mk…`,
 * `did:jwk:eyJ…`, optionally with a `#fragment`) or an https URL, from a strict character set:
 * no white space, quotes, brackets or other punctuation an instruction would need.
 */
const DID_ISSUER = /^did:[a-z0-9]+(?::[A-Za-z0-9._%-]+)+(?:#[A-Za-z0-9._%-]+)?$/
const URL_ISSUER = /^https:\/\/[A-Za-z0-9.-]+(?::\d{1,5})?(?:\/[A-Za-z0-9._~%/-]*)?$/

/**
 * An issuer the wallet stored, as the agent, the self-check and the admin page see it: as it
 * is when it is a DID or an https URL of at most 200 characters (`DID_ISSUER`, `URL_ISSUER`),
 * otherwise `UNUSUAL_ISSUER`, so free text in the wallet's metadata never reaches the model.
 * An omitted issuer matches no entry of GAIAX_TRUSTED_ISSUERS.
 */
export function displayIssuer(issuer: string): string {
  return issuer.length <= MAX_ISSUER && (DID_ISSUER.test(issuer) || URL_ISSUER.test(issuer)) ? issuer : UNUSUAL_ISSUER
}

/** Issuer trust: the issuer DID must be listed exactly (no prefix or host matching). */
export function issuerTrusted(issuer: string | undefined, trustedIssuers: readonly string[]): boolean {
  return !!issuer && trustedIssuers.includes(issuer)
}

/**
 * The wallet's matches of each query, best first, so the first-match choice picks a
 * credential the verifier will accept: valid now before outside its validity, then (when
 * `GAIAX_TRUSTED_ISSUERS` is set) a trusted issuer before any other. Nothing is dropped:
 * which credentials may be presented at all is the access key's scope, and the verifier
 * decides whether to accept them. The order within a rank stays the wallet's.
 */
export function rankMatches(
  matches: Record<string, WalletApi2CredentialOption[]>,
  trustedIssuers: readonly string[],
  now = Date.now()
): Record<string, WalletApi2CredentialOption[]> {
  const rank = (option: WalletApi2CredentialOption) =>
    (outsideValidity(option.credentialData, now) ? 2 : 0) +
    (trustedIssuers.length && !issuerTrusted(option.issuer, trustedIssuers) ? 1 : 0)
  const ranked: Record<string, WalletApi2CredentialOption[]> = Object.create(null)
  for (const [queryId, options] of Object.entries(matches))
    ranked[queryId] = options
      .map((option, index) => ({ option, index, rank: rank(option) }))
      .sort((a, b) => a.rank - b.rank || a.index - b.index)
      .map(({ option }) => option)
  return ranked
}

/**
 * The `onSelectCredentials` of the gateway's provider. After nautilus's own checks of the
 * preview, it requires the `response_uri` (where the credentials are posted) to be on
 * `TRUSTED_VERIFIERS`, takes nautilus's default choice over the ranked matches
 * (`rankMatches`) and audits the attempt (`recordAttempt` of the current
 * `presentationScope`) before anything is submitted. Throwing makes nautilus decline the
 * request at the wallet, so a presentation that cannot be audited is not made.
 */
export async function selectCredentials(
  matches: Record<string, WalletApi2CredentialOption[]>,
  preview: WalletApi2Preview,
  policy: PresentationPolicy
): Promise<CredentialSelection> {
  const context = presentationScope.getStore()
  if (!context) deny('A presentation was requested outside a gateway presentation.')
  if (!preview.responseUri) deny('The presentation request names no response_uri, so its destination cannot be checked.')
  const destination = checkUrl('response_uri', preview.responseUri, policy.trustedVerifiers, policy.allowInsecure)

  const chosen = defaultSelection(preview, rankMatches(matches, policy.trustedIssuers), context.challenge.dcql)
  if ('missing' in chosen)
    throw new CredentialPresentationError(
      `The access key has no credentials for ${chosen.missing
        .map((ids) => ids.join(' + '))
        .join(', or ')}, which the presentation requires. An admin adds the credential to the key (wallet UI: Access keys, the key, Scope).`,
      { missing: chosen.missing },
      'no-matching-credential'
    )

  const attempt: PresentationAttempt = {
    credentialIds: Object.values(chosen.selection).flat(),
    verifier: destination.host,
    holderDid: preview.holder?.did
  }
  try {
    await context.recordAttempt(attempt)
  } catch {
    // The recorder logs why.
    deny('The presentation could not be audited, so nothing was presented.')
  }
  context.attempts.push(attempt)
  return chosen.selection
}

const ACTOR = /^[\x20-\x7e]{1,128}$/

/**
 * The value nautilus sends as `X-Access-Key-Actor`: the Keycloak subject of the user the
 * job runs for, so the organisation's key activity names who caused a presentation. It is
 * an opaque id, never a token, and the wallet records it as claimed, not verified.
 */
export function actorFor(sub: string | undefined): string | undefined {
  if (!sub || !ACTOR.test(sub) || !sub.trim() || /px[kt]_/i.test(sub) || sub.includes('.')) return undefined
  return sub
}
