import { type AssetBuilder, CredentialListTypes } from '@deltadao/nautilus'
import { Inject, Injectable } from '@nestjs/common'
import { getAddress } from 'ethers'
import {
  type CredentialSummary,
  GATEWAY_CONFIG,
  type GaiaXPresetInput,
  type GaiaXService,
  type GatewayConfig,
  WALTID,
  type WaltIdService
} from '../../contracts.js'
import { issuerTrusted, validityProblem } from '../waltid/credentials.js'

/**
 * Types of the credential the Gaia-X Digital Clearing House (GXDCH) compliance service
 * issues: `gx:compliance` (Tagus) and `gx:LabelCredential` (Loire). Any other type whose
 * name contains "compliance" is accepted too.
 */
const COMPLIANCE_TYPES = new Set(['gx:compliance', 'gx:LabelCredential', 'gx:ComplianceCredential'])
const isComplianceType = (type: string) => COMPLIANCE_TYPES.has(type) || /compliance/i.test(type)

/** VC policies of the preset. `allowed-issuer` takes arguments, so it goes on each credential. */
const VC_POLICIES = ['signature', 'expired', 'not-before']

export interface ParticipantCheck {
  name: string
  ok: boolean
  detail: string
}

/**
 * The Gaia-X gate for publishing, and a self-check of the organisation's own participant
 * credentials. Implemented from the nautilus identity guide and the Gaia-X specifications;
 * no code from the enterprise market's Gaia-X utilities.
 */
@Injectable()
export class GaiaXIntegration implements GaiaXService {
  constructor(
    @Inject(GATEWAY_CONFIG) private readonly config: GatewayConfig,
    @Inject(WALTID) private readonly waltid: WaltIdService
  ) {}

  /**
   * Gates an asset on Gaia-X credentials, following the nautilus identity guide:
   *
   * - `request_credentials`: each `GAIAX_CREDENTIAL_TYPES` type as `jwt_vc_json`, with the
   *   `allowed-issuer` policy listing `GAIAX_TRUSTED_ISSUERS` on the credential (the policy
   *   server drops the arguments of asset-level VC policies);
   * - VC policies `signature`, `expired`, `not-before`;
   * - VP policies `signature` and `minimum-credentials`, and **no `holder-binding`**: Gaia-X
   *   `vc+jwt` credentials have a URL subject, and holder-binding would refuse every holder;
   * - the address allow list, required: without holder binding the credential is a bearer
   *   credential, and the credential type alone is not a reliable gate (identity guide,
   *   "Known limitation"). Never `'*'`.
   */
  applyPreset(builder: unknown, input: GaiaXPresetInput): void {
    const asset = builder as AssetBuilder
    if (
      !asset ||
      typeof asset.addRequestCredentials !== 'function' ||
      typeof asset.addCredentialAddresses !== 'function' ||
      typeof asset.setVcPolicies !== 'function' ||
      typeof asset.setVpPolicies !== 'function'
    )
      throw new Error('The Gaia-X preset needs a nautilus AssetBuilder.')

    const addresses = normaliseAddresses(input?.allowedAddresses)
    const types = this.config.GAIAX_CREDENTIAL_TYPES
    const issuers = this.config.GAIAX_TRUSTED_ISSUERS
    if (!types.length) throw new Error('The Gaia-X preset needs at least one credential type (GAIAX_CREDENTIAL_TYPES).')
    if (!issuers.length)
      throw new Error(
        'The Gaia-X preset needs trusted issuers (GAIAX_TRUSTED_ISSUERS): without issuer trust any self-issued credential of the type passes.'
      )

    asset
      .addCredentialAddresses(CredentialListTypes.ALLOW, addresses)
      .addRequestCredentials(
        CredentialListTypes.ALLOW,
        types.map((type) => ({
          type,
          format: 'jwt_vc_json',
          policies: [{ policy: 'allowed-issuer', args: [...issuers] }]
        }))
      )
      .setVcPolicies(CredentialListTypes.ALLOW, [...VC_POLICIES])
      .setVpPolicies(CredentialListTypes.ALLOW, [
        { policy: 'signature' },
        { policy: 'minimum-credentials', args: String(types.length) }
      ])
  }

  /**
   * Checks the organisation's own credentials in walt.id: each required type present,
   * valid now and from a trusted issuer, and a compliance credential present and valid.
   *
   * TODO: the PoC does not call the GXDCH compliance service (or the registry for issuer
   * trust anchors and revocation); it checks only what the wallet holds.
   */
  async verifyOwnParticipant(): Promise<{ ok: boolean; checks: ParticipantCheck[] }> {
    const checks: ParticipantCheck[] = []
    let credentials: CredentialSummary[]
    try {
      credentials = await this.waltid.listCredentials()
      checks.push({ name: 'wallet', ok: true, detail: `${credentials.length} credential(s) in the walt.id wallet` })
    } catch (error) {
      checks.push({
        name: 'wallet',
        ok: false,
        detail: `walt.id could not be read: ${(error instanceof Error ? error.message : String(error)).slice(0, 200)}`
      })
      return { ok: false, checks }
    }

    const issuers = this.config.GAIAX_TRUSTED_ISSUERS
    checks.push({
      name: 'trusted issuers configured',
      ok: issuers.length > 0,
      detail: issuers.length ? issuers.join(', ') : 'GAIAX_TRUSTED_ISSUERS is empty, so no issuer can be trusted'
    })

    for (const type of this.config.GAIAX_CREDENTIAL_TYPES)
      checks.push(this.typeCheck(`credential ${type}`, credentials.filter((c) => c.types.includes(type)), issuers))

    checks.push(
      this.typeCheck(
        'compliance credential',
        credentials.filter((c) => c.types.some(isComplianceType)),
        issuers
      )
    )

    return { ok: checks.every((check) => check.ok), checks }
  }

  /** Passes when at least one candidate is valid now and from a trusted issuer. */
  private typeCheck(name: string, candidates: CredentialSummary[], issuers: readonly string[]): ParticipantCheck {
    if (!candidates.length) return { name, ok: false, detail: 'not in the wallet' }

    const problems: string[] = []
    for (const credential of candidates) {
      const invalid = validityProblem(credential)
      if (invalid) {
        problems.push(`${credential.id}: ${invalid}`)
        continue
      }
      if (!issuerTrusted(credential.issuer, issuers)) {
        problems.push(`${credential.id}: issuer ${credential.issuer ?? 'unknown'} is not trusted`)
        continue
      }
      return {
        name,
        ok: true,
        detail: `${credential.id} from ${credential.issuer}${credential.validUntil ? `, valid until ${credential.validUntil}` : ''}`
      }
    }
    return { name, ok: false, detail: problems.join('; ').slice(0, 1000) }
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
