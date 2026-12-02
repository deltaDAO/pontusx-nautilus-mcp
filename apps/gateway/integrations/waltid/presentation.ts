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

/**
 * The `onSelectCredentials` of the gateway's provider. After nautilus's own checks of the
 * preview, it requires the `response_uri` (where the credentials are posted) to be on
 * `TRUSTED_VERIFIERS`, takes nautilus's default choice and records the attempt in the
 * current `presentationScope` before anything is submitted. Throwing makes nautilus decline
 * the request at the wallet.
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

  const chosen = defaultSelection(preview, matches, context.challenge.dcql)
  if ('missing' in chosen)
    throw new CredentialPresentationError(
      `The access key has no credentials for ${chosen.missing
        .map((ids) => ids.join(' + '))
        .join(', or ')}, which the presentation requires. An admin adds the credential to the key (wallet UI: Access keys, the key, Scope).`,
      { missing: chosen.missing },
      'no-matching-credential'
    )

  context.attempts.push({
    credentialIds: Object.values(chosen.selection).flat(),
    verifier: destination.host,
    holderDid: preview.holder?.did
  })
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
