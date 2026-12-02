import { type AssetBuilder, CredentialListTypes, type SsiPolicyV2Value } from '@deltadao/nautilus'
import { Inject, Injectable } from '@nestjs/common'
import { getAddress } from 'ethers'
import {
  type AccessKeyScope,
  type CredentialListing,
  GATEWAY_CONFIG,
  type GaiaXPresetInput,
  type GaiaXService,
  type GatewayConfig,
  WALTID,
  type WaltIdService
} from '../../contracts.js'

/** VC policies of the preset, as the native SSI module names them. Issuer trust goes per query. */
const VC_POLICIES = ['signature', 'expiration', 'not_before'] as const

export interface ParticipantCheck {
  name: string
  ok: boolean
  detail: string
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
   * send for `jwt_vc_json` sessions; and that issuer trust is configured.
   *
   * With "Read credential list" the key also reveals each credential's issuer, which is
   * checked against GAIAX_TRUSTED_ISSUERS. Types and validity stay unknown here (they are
   * shown on the wallet UI's Credentials page); the verifier checks them at every
   * presentation (`expiration`, `not_before`, `allowed_issuer`).
   */
  async verifyOwnParticipant(): Promise<{ ok: boolean; checks: ParticipantCheck[] }> {
    const checks: ParticipantCheck[] = []
    let scope: AccessKeyScope
    try {
      scope = await this.waltid.keyScope()
      checks.push({
        name: 'access key',
        ok: true,
        detail: `${scope.keyId} (${scope.keyName}) of ${scope.organization}, wallet ${scope.walletId}, expires ${scope.expiresAt}`
      })
    } catch (error) {
      checks.push({
        name: 'access key',
        ok: false,
        detail: `the wallet could not be reached with the access key: ${(error instanceof Error ? error.message : String(error)).slice(0, 200)}`
      })
      return { ok: false, checks }
    }

    checks.push({
      name: 'may present',
      ok: scope.scopes.includes('present'),
      detail: scope.scopes.includes('present')
        ? 'the key has the present right'
        : 'the key may not present credentials; an admin turns on "Present credentials" for it'
    })
    checks.push({
      name: 'credentials in scope',
      ok: scope.credentialIds.length > 0,
      detail: scope.credentialIds.length
        ? scope.credentialIds.join(', ').slice(0, 1000)
        : 'none; an admin adds the Gaia-X credentials to the key (wallet UI: Access keys, the key, Scope)'
    })
    checks.push({
      name: 'unbound requests',
      ok: scope.unboundRequests,
      detail: scope.unboundRequests
        ? 'the key may answer requests not bound to a consumer address'
        : "today's nodes send Gaia-X (jwt_vc_json) requests without a consumer binding, which the key may not answer; an admin turns on \"Answer requests that are not bound to a consumer address\""
    })

    const issuers = this.config.GAIAX_TRUSTED_ISSUERS
    checks.push({
      name: 'trusted issuers configured',
      ok: issuers.length > 0,
      detail: issuers.length ? issuers.join(', ') : 'GAIAX_TRUSTED_ISSUERS is empty, so no issuer can be trusted'
    })
    if (issuers.length) checks.push(await this.issuerCheck(issuers))

    return { ok: checks.every((check) => check.ok), checks }
  }

  /**
   * Whether the key's credentials come from trusted issuers, from the credential list when
   * the key may read it ("Read credential list"). Passes when at least one does; names the
   * others. Without that right the issuers are unknown here, which is reported, not failed:
   * the verifier checks them at every presentation (`allowed_issuer`).
   */
  private async issuerCheck(issuers: readonly string[]): Promise<ParticipantCheck> {
    const name = 'credentials from trusted issuers'
    let listing: CredentialListing
    try {
      listing = await this.waltid.listCredentials()
    } catch (error) {
      return {
        name,
        ok: false,
        detail: `the credential list could not be read: ${(error instanceof Error ? error.message : String(error)).slice(0, 200)}`
      }
    }
    if (!listing.readable) return { name, ok: true, detail: `not checked: ${listing.reason}` }
    const trusted = listing.credentials.filter((credential) => credential.issuer && issuers.includes(credential.issuer))
    const others = listing.credentials.filter((credential) => !trusted.includes(credential))
    const named = (list: typeof trusted) =>
      list.map((credential) => `${credential.id} (${credential.issuer ?? 'issuer unknown'})`).join(', ')
    if (!trusted.length)
      return {
        name,
        ok: false,
        detail: listing.credentials.length
          ? `none of the key's credentials comes from GAIAX_TRUSTED_ISSUERS: ${named(others)}`.slice(0, 1000)
          : 'the key lists no credentials'
      }
    return {
      name,
      ok: true,
      detail: [`trusted: ${named(trusted)}`, ...(others.length ? [`other issuers: ${named(others)}`] : [])].join('; ').slice(0, 1000)
    }
  }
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
