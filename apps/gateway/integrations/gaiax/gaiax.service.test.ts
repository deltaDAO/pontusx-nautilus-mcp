import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { AssetBuilder, GAIAX_RESERVED_QUERY_IDS, validateSsiPolicyV2Value } from '@deltadao/nautilus'
import type { AccessKeyScope, CredentialListing, GatewayConfig, WaltIdService } from '../../contracts.js'
import { UNUSUAL_ISSUER } from '../waltid/presentation.js'
import { GaiaXIntegration, gaiaxPolicy, ISSUER_CHECK, participantReport, queryIdFor } from './gaiax.service.js'

const ISSUER = 'did:web:registry.lab.gaia-x.eu:development'
const CONSUMER = '0x1B083D8584dd3e6Ff37d04a6e7e82b5F622f3985'

const scope = (overrides: Partial<AccessKeyScope> = {}): AccessKeyScope => ({
  keyId: 'ak_01TEST',
  keyName: 'MCP gateway',
  organization: 'acme',
  walletId: 'wallet-1',
  address: CONSUMER,
  scopes: ['present'],
  expiresAt: '2027-03-01T00:00:00.000Z',
  credentialIds: ['cred-1'],
  presentAsOrg: true,
  ddoSigning: false,
  unboundRequests: true,
  ...overrides
})

const trustedListing = async (): Promise<CredentialListing> => ({
  readable: true,
  credentials: [{ id: 'cred-1', format: 'jwt_vc_json', issuer: ISSUER, store: 'org' }]
})

const integration = (
  keyScope: () => Promise<AccessKeyScope>,
  config: Partial<GatewayConfig> = {},
  listCredentials: (scope: Pick<AccessKeyScope, 'keyId' | 'credentialIds'>) => Promise<CredentialListing> = trustedListing
) =>
  new GaiaXIntegration(
    { GAIAX_CREDENTIAL_TYPES: ['gx:LegalPerson'], GAIAX_TRUSTED_ISSUERS: [ISSUER], ...config } as GatewayConfig,
    { keyScope, listCredentials } as unknown as WaltIdService
  )

describe('Gaia-X preset (SSIpolicyV2)', () => {
  it('writes a value the node accepts', () => {
    const value = gaiaxPolicy(['gx:LegalPerson', 'gx:LegalRegistrationNumber'], [ISSUER])
    validateSsiPolicyV2Value(value)
    assert.deepEqual(value.dcql.credentials[0], {
      id: 'vc0_gx_LegalPerson',
      format: 'jwt_vc_json',
      meta: { type_values: [['gx:LegalPerson']] }
    })
    assert.deepEqual(value.vcPolicies, ['signature', 'expiration', 'not_before'])
    assert.deepEqual(value.specificVcPolicies?.vc1_gx_LegalRegistrationNumber, [
      { policy: 'allowed_issuer', allowed_issuer: [ISSUER] }
    ])
    assert.equal(value.gaiax, undefined)
    assert.equal(value.consumerBinding, undefined)
  })

  it('makes valid query ids that never take a reserved Gaia-X id', () => {
    for (const [index, type] of ['gx:LegalPerson', 'https://w3id.org/gaia-x/development#LegalPerson', 'gx_compliance', '::', 'x'.repeat(80)].entries()) {
      const id = queryIdFor(type, index)
      assert.match(id, /^[A-Za-z0-9_-]{1,64}$/)
      assert.ok(!GAIAX_RESERVED_QUERY_IDS.includes(id), id)
    }
  })

  it('applies to a nautilus AssetBuilder with the address allow list', () => {
    const builder = new AssetBuilder()
    integration(async () => scope()).applyPreset(builder, { allowedAddresses: [CONSUMER.toLowerCase()] })
    // The builder's draft (internal): `asset.ddo.credentials`.
    const draft = builder as unknown as { asset: { ddo: { credentials: { allow: Array<{ type: string; values: unknown[] }> } } } }
    const allow = draft.asset.ddo.credentials.allow
    assert.deepEqual(
      allow.map((entry) => entry.type),
      ['address', 'SSIpolicyV2']
    )
    assert.deepEqual(allow[0].values, [{ address: CONSUMER }])
  })

  it('refuses without types, issuers or explicit addresses', () => {
    const builder = new AssetBuilder()
    assert.throws(() => integration(async () => scope(), { GAIAX_TRUSTED_ISSUERS: [] }).applyPreset(builder, { allowedAddresses: [CONSUMER] }), /trusted issuers/)
    assert.throws(() => integration(async () => scope(), { GAIAX_CREDENTIAL_TYPES: [] }).applyPreset(builder, { allowedAddresses: [CONSUMER] }), /credential type/)
    assert.throws(() => integration(async () => scope()).applyPreset(builder, { allowedAddresses: ['*'] }), /'\*'/)
    assert.throws(() => integration(async () => scope()).applyPreset(builder, { allowedAddresses: [] }), /allow list/)
  })
})

describe('Gaia-X participant self-check', () => {
  const status = (result: { checks: Array<{ name: string; status: string }> }, name: string) =>
    result.checks.find((check) => check.name === name)?.status

  it('passes for a key that may present Gaia-X credentials', async () => {
    const result = await integration(async () => scope()).verifyOwnParticipant()
    assert.equal(result.ok, true, JSON.stringify(result.checks))
    assert.deepEqual(
      result.checks.map((check) => check.name),
      ['access key', 'may present', 'credentials in scope', 'unbound requests', 'trusted issuers configured', ISSUER_CHECK]
    )
    assert.ok(result.checks.slice(0, -1).every((check) => check.status === 'pass'))
    assert.equal(result.checks.at(-1)!.status, 'info', 'a trusted stored issuer is no evidence, so never a pass')
    assert.match(result.checks.at(-1)!.detail, /stored issuer is trusted: cred-1 \(did:web:registry/)
    assert.match(result.checks.at(-1)!.detail, /not verified here: .*signature, type, validity/)
    assert.equal(result.summary, `5 pass, 0 fail, 0 warn, 1 info, 0 skipped. for information only: ${ISSUER_CHECK}`)
  })

  it('reads the list for the scope it checked', async () => {
    let asked: unknown
    await integration(async () => scope({ credentialIds: ['cred-9'] }), {}, async (s) => {
      asked = s.credentialIds
      return { readable: true, credentials: [] }
    }).verifyOwnParticipant()
    assert.deepEqual(asked, ['cred-9'])
  })

  it('warns, without failing, when no stored issuer is trusted, and names the issuers', async () => {
    const result = await integration(async () => scope(), {}, async () => ({
      readable: true,
      credentials: [{ id: 'cred-1', format: 'jwt_vc_json', issuer: 'did:web:self.example.com' }, { id: 'cred-2', format: 'jwt_vc_json' }]
    })).verifyOwnParticipant()
    assert.equal(result.ok, true, 'unverified metadata does not decide the result')
    const check = result.checks.at(-1)!
    assert.equal(check.status, 'warn')
    assert.match(check.detail, /cred-1 \(did:web:self\.example\.com\), cred-2 \(issuer unknown\)/)
    assert.match(result.summary, /1 warn.*warnings: issuer claimed by stored credential/)
  })

  it('never turns a failing setup into a pass with a trusted stored issuer', async () => {
    const result = await integration(async () => scope({ scopes: [], unboundRequests: false })).verifyOwnParticipant()
    assert.equal(status(result, ISSUER_CHECK), 'info')
    assert.equal(result.ok, false)
    assert.match(result.summary, /failed: may present; unbound requests/)
  })

  it('names other issuers when at least one stored issuer is trusted', async () => {
    const result = await integration(async () => scope(), {}, async () => ({
      readable: true,
      credentials: [
        { id: 'cred-1', format: 'jwt_vc_json', issuer: ISSUER },
        { id: 'cred-2', format: 'jwt_vc_json', issuer: 'did:web:self.example.com' }
      ]
    })).verifyOwnParticipant()
    assert.equal(result.ok, true, JSON.stringify(result.checks))
    assert.equal(result.checks.at(-1)!.status, 'info')
    assert.match(result.checks.at(-1)!.detail, /other issuers: cred-2/)
  })

  it('names an omitted stored issuer as such and never trusts it', async () => {
    const result = await integration(async () => scope(), {}, async () => ({
      readable: true,
      credentials: [{ id: 'cred-1', format: 'jwt_vc_json', issuer: UNUSUAL_ISSUER }]
    })).verifyOwnParticipant()
    assert.equal(result.checks.at(-1)!.status, 'warn')
    assert.match(result.checks.at(-1)!.detail, /cred-1 \(unusual issuer omitted\)/)
  })

  it('compares issuers exactly', async () => {
    const result = await integration(async () => scope(), {}, async () => ({
      readable: true,
      credentials: [{ id: 'cred-1', format: 'jwt_vc_json', issuer: `${ISSUER}:sub` }]
    })).verifyOwnParticipant()
    assert.equal(result.checks.at(-1)!.status, 'warn')
  })

  it('skips the issuer check for a key without "Read credential list", and says so', async () => {
    const result = await integration(async () => scope(), {}, async () => ({ readable: false, reason: 'the access key may not read the credential list' })).verifyOwnParticipant()
    assert.equal(result.ok, true, JSON.stringify(result.checks))
    assert.equal(result.checks.at(-1)!.status, 'skipped')
    assert.match(result.checks.at(-1)!.detail, /^not checked: the access key may not read/)
    assert.match(result.summary, /1 skipped.*not checked: issuer claimed by stored credential/)
  })

  it('skips the issuer check when the list cannot be read', async () => {
    const result = await integration(async () => scope(), {}, async () => {
      throw new Error('gateway_unreachable')
    }).verifyOwnParticipant()
    assert.equal(result.ok, true)
    assert.equal(result.checks.at(-1)!.status, 'skipped')
    assert.match(result.checks.at(-1)!.detail, /could not be read: gateway_unreachable/)
  })

  it('skips the issuer check without trusted issuers (that check already fails)', async () => {
    const result = await integration(async () => scope(), { GAIAX_TRUSTED_ISSUERS: [] }).verifyOwnParticipant()
    assert.equal(result.ok, false)
    assert.equal(status(result, 'trusted issuers configured'), 'fail')
    assert.equal(status(result, ISSUER_CHECK), 'skipped')
  })

  it('names what an admin has to change', async () => {
    const result = await integration(async () => scope({ scopes: [], credentialIds: [], unboundRequests: false })).verifyOwnParticipant()
    assert.equal(result.ok, false)
    const failed = result.checks.filter((check) => check.status === 'fail').map((check) => check.name)
    assert.deepEqual(failed, ['may present', 'credentials in scope', 'unbound requests'])
  })

  it('fails when the key does not work', async () => {
    const result = await integration(async () => {
      throw new Error('key_revoked')
    }).verifyOwnParticipant()
    assert.equal(result.ok, false)
    assert.equal(result.checks[0].status, 'fail')
    assert.match(result.checks[0].detail, /key_revoked/)
  })
})

describe('participantReport', () => {
  it('is ok when nothing failed, whatever was skipped or warned', () => {
    assert.equal(participantReport([{ name: 'a', status: 'skipped', detail: '' }, { name: 'b', status: 'warn', detail: '' }]).ok, true)
    assert.equal(participantReport([{ name: 'a', status: 'pass', detail: '' }, { name: 'b', status: 'fail', detail: '' }]).ok, false)
  })

  it('counts info apart from pass and names it', () => {
    const report = participantReport([
      { name: 'a', status: 'pass', detail: '' },
      { name: 'b', status: 'info', detail: '' }
    ])
    assert.equal(report.ok, true)
    assert.equal(report.summary, '1 pass, 0 fail, 0 warn, 1 info, 0 skipped. for information only: b')
  })
})
