import { type AssetBuilder, CredentialListTypes, type SsiPolicyV2Value } from '@deltadao/nautilus'
import { Inject, Injectable } from '@nestjs/common'
import { getAddress } from 'ethers'
import {
  type AccessKeyScope,
  type CheckStatus,
  type CredentialListing,
  GATEWAY_CONFIG,
  type GaiaXPresetInput,
  type GaiaXService,
  type GatewayConfig,
  type ParticipantCheck,
  type ParticipantReport,
  WALTID,
  type WaltIdService
} from '../../contracts.js'
import { issuerTrusted } from '../waltid/presentation.js'

/** VC policies of the preset, as the native SSI module names them. Issuer trust goes per query. */
const VC_POLICIES = ['signature', 'expiration', 'not_before'] as const

export type { ParticipantCheck, ParticipantReport } from '../../contracts.js'

/** Name of the informational issuer check: it reads the wallet's stored metadata, not the credential. */
export const ISSUER_CHECK = 'issuer claimed by stored credential is trusted (not verified)'

const NOT_VERIFIED =
  "not verified here: the node's verifier checks each credential's signature, type, validity and issuer at every presentation"

const passOrFail = (ok: boolean): CheckStatus => (ok ? 'pass' : 'fail')

/**
 * The report of a list of checks: `ok` when none failed (`warn`, `info` and `skipped` do not
 * decide it), and a one-line summary that counts each status and names every check that did
 * not pass.
 */
export function participantReport(checks: ParticipantCheck[]): ParticipantReport {
  const named = (status: CheckStatus) => checks.filter((check) => check.status === status).map((check) => check.name)
  const failed = named('fail')
  const counts = (['pass', 'fail', 'warn', 'info', 'skipped'] as const).map((status) => `${named(status).length} ${status}`).join(', ')
  const notes = [
    ...(failed.length ? [`failed: ${failed.join('; ')}`] : []),
    ...(named('warn').length ? [`warnings: ${named('warn').join('; ')}`] : []),
    ...(named('info').length ? [`for information only: ${named('info').join('; ')}`] : []),
    ...(named('skipped').length ? [`not checked: ${named('skipped').join('; ')}`] : [])
  ]
  return { ok: failed.length === 0, summary: [counts, ...notes].join('. '), checks }
}

/**
 * A DCQL query id for a credential type: `[A-Za-z0-9_-]`, at most 64 characters, and never
 * one of the ids the node reserves for its own Gaia-X queries (`gx_compliance`,
 * `gx_legal_person`, `gx_service_offering`), which the `vc<index>_` prefix rules out.
 */
export function queryIdFor(type: string, index: number): string {
  const name = type.replace(/[^A-Za-z0-9_-]+/g, '_').replace(/^_+|_+$/g, '') || 'credential'
  return `vc${index}_${name}`.slice(0, 64)
}

/**
 * The `SSIpolicyV2` value of the preset: each `GAIAX_CREDENTIAL_TYPES` type as a
 * `jwt_vc_json` DCQL query, each with the `allowed_issuer` policy listing
 * `GAIAX_TRUSTED_ISSUERS`, and the VC policies `signature`, `expiration`, `not_before`.
 * Without `consumerBinding`: Gaia-X credentials have a URL subject, not the consumer's did:pkh.
 */
export function gaiaxPolicy(types: readonly string[], issuers: readonly string[]): SsiPolicyV2Value {
  const ids = types.map(queryIdFor)
  return {
    version: '2',
    dcql: {
      credentials: types.map((type, index) => ({ id: ids[index], format: 'jwt_vc_json', meta: { type_values: [[type]] } }))
    },
    vcPolicies: [...VC_POLICIES],
    specificVcPolicies: Object.fromEntries(
      ids.map((id) => [id, [{ policy: 'allowed_issuer' as const, allowed_issuer: [...issuers] }]])
    )
  }
}

/**
 * The Gaia-X gate for publishing, and a self-check of what the organisation's access key
 * can present. Implemented from the nautilus identity guide and the Gaia-X specifications;
 * no code from the enterprise market's Gaia-X utilities.
 */
@Injectable()
export class GaiaXIntegration implements GaiaXService {
  constructor(
    @Inject(GATEWAY_CONFIG) private readonly config: GatewayConfig,
    @Inject(WALTID) private readonly waltid: WaltIdService
  ) {}

  /**
   * Gates an asset on Gaia-X credentials for a node with the native SSI module
   * (`SSIpolicyV2`, see `gaiaxPolicy`), and on an address allow list, which is required:
   * without holder binding the credential is a bearer credential, and the credential type
   * alone is not a reliable gate (identity guide, "Known limitation"). Never `'*'`.
   *
   * nautilus checks the value as the node will before anything is published and throws an
   * `SsiPolicyValidationError` for one the node would refuse.
   */
  applyPreset(builder: unknown, input: GaiaXPresetInput): void {
    const asset = builder as AssetBuilder
    if (!asset || typeof asset.addSsiPolicyV2 !== 'function' || typeof asset.addCredentialAddresses !== 'function')
      throw new Error('The Gaia-X preset needs a nautilus AssetBuilder.')

    const addresses = normaliseAddresses(input?.allowedAddresses)
    const types = this.config.GAIAX_CREDENTIAL_TYPES
    const issuers = this.config.GAIAX_TRUSTED_ISSUERS
    if (!types.length) throw new Error('The Gaia-X preset needs at least one credential type (GAIAX_CREDENTIAL_TYPES).')
    if (!issuers.length)
      throw new Error(
        'The Gaia-X preset needs trusted issuers (GAIAX_TRUSTED_ISSUERS): without issuer trust any self-issued credential of the type passes.'
      )

    asset.addCredentialAddresses(CredentialListTypes.ALLOW, addresses).addSsiPolicyV2(gaiaxPolicy(types, issuers))
  }

  /**
   * Checks that the organisation's access key can present for a Gaia-X gate: it works, may
   * present, has credentials in its scope, and may answer the unbound requests today's nodes
   * send for `jwt_vc_json` sessions; and that issuer trust is configured. `ok` is true when
   * none of these fails.
   *
   * With "Read credential list" the key also reveals the issuer the wallet stored for each
   * credential, compared with GAIAX_TRUSTED_ISSUERS in an informational check (`ISSUER_CHECK`)
   * that never decides `ok`: the stored issuer is unverified metadata, and types and validity
   * are unknown here. A mismatch is a warning; a match is no evidence. The verifier checks
   * signature, type, validity and issuer at every presentation.
   */
  async verifyOwnParticipant(): Promise<ParticipantReport> {
    const checks: ParticipantCheck[] = []
    let scope: AccessKeyScope
    try {
      scope = await this.waltid.keyScope()
      checks.push({
        name: 'access key',
        status: 'pass',
        detail: `${scope.keyId} (${scope.keyName}) of ${scope.organization}, wallet ${scope.walletId}, expires ${scope.expiresAt}`
      })
    } catch (error) {
      checks.push({
        name: 'access key',
        status: 'fail',
        detail: `the wallet could not be reached with the access key: ${errorText(error)}`
      })
      return participantReport(checks)
    }

    checks.push({
      name: 'may present',
      status: passOrFail(scope.scopes.includes('present')),
      detail: scope.scopes.includes('present')
        ? 'the key has the present right'
        : 'the key may not present credentials; an admin turns on "Present credentials" for it'
    })
    checks.push({
      name: 'credentials in scope',
      status: passOrFail(scope.credentialIds.length > 0),
      detail: scope.credentialIds.length
        ? scope.credentialIds.join(', ').slice(0, 1000)
        : 'none; an admin adds the Gaia-X credentials to the key (wallet UI: Access keys, the key, Scope)'
    })
    checks.push({
      name: 'unbound requests',
      status: passOrFail(scope.unboundRequests),
      detail: scope.unboundRequests
        ? 'the key may answer requests not bound to a consumer address'
        : "today's nodes send Gaia-X (jwt_vc_json) requests without a consumer binding, which the key may not answer; an admin turns on \"Answer requests that are not bound to a consumer address\""
    })

    const issuers = this.config.GAIAX_TRUSTED_ISSUERS
    checks.push({
      name: 'trusted issuers configured',
      status: passOrFail(issuers.length > 0),
      detail: issuers.length ? issuers.join(', ') : 'GAIAX_TRUSTED_ISSUERS is empty, so no issuer can be trusted'
    })
    checks.push(
      issuers.length
        ? await this.issuerCheck(scope, issuers)
        : { name: ISSUER_CHECK, status: 'skipped', detail: 'GAIAX_TRUSTED_ISSUERS is empty (see above)' }
    )

    return participantReport(checks)
  }

  /**
   * Informational: whether the issuer the wallet stored for at least one of the key's
   * credentials is in GAIAX_TRUSTED_ISSUERS, from the credential list when the key may read
   * it ("Read credential list"). `warn` when none is, `info` (no evidence, never a pass)
   * when one is, `skipped` when the list cannot be read. Never `fail`: the stored issuer is metadata the
   * wallet kept at import, not a verified claim.
   */
  private async issuerCheck(scope: AccessKeyScope, issuers: readonly string[]): Promise<ParticipantCheck> {
    const name = ISSUER_CHECK
    let listing: CredentialListing
    try {
      listing = await this.waltid.listCredentials(scope)
    } catch (error) {
      listing = { readable: false, reason: `the credential list could not be read: ${errorText(error)}` }
    }
    if (!listing.readable) return { name, status: 'skipped', detail: `not checked: ${listing.reason}` }
    const trusted = listing.credentials.filter((credential) => issuerTrusted(credential.issuer, issuers))
    const others = listing.credentials.filter((credential) => !trusted.includes(credential))
    const named = (list: typeof trusted) =>
      list.map((credential) => `${credential.id} (${credential.issuer ?? 'issuer unknown'})`).join(', ')
    if (!trusted.length)
      return {
        name,
        status: 'warn',
        detail: (listing.credentials.length
          ? `no credential of the key names an issuer in GAIAX_TRUSTED_ISSUERS in the wallet's stored metadata, so the verifier's allowed_issuer policy will likely refuse them: ${named(others)}`
          : 'the wallet lists none of the key\'s credentials'
        ).slice(0, 900) + `; ${NOT_VERIFIED}`
    }
    return {
      name,
      status: 'info',
      detail:
        [`stored issuer is trusted: ${named(trusted)}`, ...(others.length ? [`other issuers: ${named(others)}`] : [])]
          .join('; ')
          .slice(0, 900) + `; ${NOT_VERIFIED}`
    }
  }
}

function errorText(error: unknown): string {
  return (error instanceof Error ? error.message : String(error)).slice(0, 200)
}

/** Checksummed, de-duplicated addresses. Throws on none, on `'*'` and on anything else. */
function normaliseAddresses(addresses: unknown): string[] {
  if (!Array.isArray(addresses) || !addresses.length)
    throw new Error('The Gaia-X preset needs an explicit address allow list (allowedAddresses).')
  const out = new Set<string>()
  for (const address of addresses) {
    if (address === '*') throw new Error("The Gaia-X preset does not allow '*' in the address allow list.")
    if (typeof address !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(address))
      throw new Error(`Not an address: ${String(address).slice(0, 60)}`)
    out.add(getAddress(address.toLowerCase()))
  }
  return [...out]
}
