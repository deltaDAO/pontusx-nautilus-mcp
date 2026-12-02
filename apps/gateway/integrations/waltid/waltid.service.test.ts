import assert from 'node:assert/strict'
import { mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { crc32 } from 'node:zlib'
import { describe, it } from 'node:test'
import {
  type AccessKeyAccount,
  type CredentialChallenge,
  CredentialPresentationError,
  type OceanNodeClient,
  PolicyDeniedError,
  PolicySessionResolver,
  type WalletApi2AccessKeyOptions
} from '@deltadao/nautilus'
import { SecretRegistry } from '../../../../libs/secrets/index.js'
import type { AuditFields, GatewayConfig, SignerCallContext } from '../../contracts.js'
import { challengeFor, previewFor } from './test-fixtures.js'
import { type AccessKeyProvider, WaltIdIntegration } from './waltid.service.js'

const WALLET = '0x1B083D8584dd3e6Ff37d04a6e7e82b5F622f3985'

const account = (overrides: Partial<AccessKeyAccount> = {}): AccessKeyAccount =>
  ({
    kind: 'access-key',
    keyId: 'ak_01TEST',
    keyName: 'MCP gateway',
    organization: 'acme',
    walletId: 'wallet-1',
    address: WALLET,
    scopes: ['present'],
    expiresAt: new Date(Date.now() + 90 * 86_400_000).toISOString(),
    tokenExpiresAt: new Date(Date.now() + 600_000).toISOString(),
    credentialIds: ['cred-1'],
    presentAsOrg: true,
    ddoSigning: false,
    unboundRequests: true,
    ...overrides
  }) as AccessKeyAccount

interface Fake {
  options?: WalletApi2AccessKeyOptions
  presented: CredentialChallenge[]
  /** Presentations the fake wallet submitted (after `onSelectCredentials` returned). */
  submitted: number
  /** What the fake wallet does after nautilus would have asked onSelectCredentials. */
  afterSelect?: () => Promise<void>
  account: () => Promise<AccessKeyAccount>
  revoked: number
  /** Audit rows the fake recorder fails to write, as a database outage would. */
  auditFails?: (event: AuditFields) => boolean
}

/** The service with nautilus's provider replaced by one that calls `onSelectCredentials` as nautilus does. */
class TestIntegration extends WaltIdIntegration {
  constructor(
    config: Partial<GatewayConfig>,
    readonly fake: Fake,
    readonly events: AuditFields[],
    context?: SignerCallContext
  ) {
    super(
      {
        TRUSTED_NODES: ['https://node.example.com'],
        TRUSTED_VERIFIERS: ['verifier.example.com'],
        GAIAX_TRUSTED_ISSUERS: [],
        ALLOW_INSECURE_HTTP: false,
        PONTUSX_WALLET_URL: 'https://wallet.example.com',
        PONTUSX_ACCESS_KEY_FILE: '/run/secrets/pontusx-access-key',
        ...config
      } as GatewayConfig,
      { getAddress: async () => WALLET, currentCallContext: () => context } as never,
      {
        record: async (event: AuditFields) => {
          if (fake.auditFails?.(event)) throw new Error('audit trail unavailable')
          events.push(event)
        }
      },
      new SecretRegistry()
    )
  }

  protected override createProvider(options: WalletApi2AccessKeyOptions): AccessKeyProvider {
    const fake = this.fake
    fake.options = options
    return {
      prepare: async () => undefined,
      present: async (challenge: CredentialChallenge) => {
        fake.presented.push(challenge)
        const matches = { legal_person: [{ queryId: 'legal_person', credentialId: 'cred-1' }] }
        // nautilus declines at the wallet, and submits nothing, when the hook throws.
        await options.onSelectCredentials?.(matches, previewFor())
        fake.submitted++
        await fake.afterSelect?.()
      },
      tokenSource: {
        check: () => fake.account(),
        revoke: async () => {
          fake.revoked++
        }
      }
    } as unknown as AccessKeyProvider
  }
}

const setup = (config: Partial<GatewayConfig> = {}, context?: SignerCallContext) => {
  const fake: Fake = { presented: [], submitted: 0, account: async () => account(), revoked: 0 }
  const events: AuditFields[] = []
  return { service: new TestIntegration(config, fake, events, context), fake, events }
}

const user: SignerCallContext = { requestId: 'req-1', onBehalfOf: { sub: 'user-sub-1', username: 'alice' } }

describe('WaltIdIntegration (wallet-api2 with an access key)', () => {
  it('builds nautilus\'s provider from the key file, pinned to the organisation wallet', async () => {
    const { service, fake } = setup({ PONTUSX_ORGANIZATION: 'acme' }, user)
    await service.keyScope()
    const options = fake.options!
    assert.equal(options.gateway, 'https://wallet.example.com/api/gateway')
    assert.equal(options.accessKeyFile, '/run/secrets/pontusx-access-key')
    assert.equal(options.accessKey, undefined)
    assert.equal(options.address, WALLET)
    assert.equal(options.organization, 'acme')
    assert.equal(options.allowInsecureTransport, false)
    // The user the job runs for, as the key's audit actor.
    assert.equal(typeof options.actor === 'function' ? await options.actor() : options.actor, 'user-sub-1')
  })

  it('passes a key given directly', async () => {
    const { service, fake } = setup({ PONTUSX_ACCESS_KEY_FILE: undefined, PONTUSX_ACCESS_KEY: 'pxk_direct_test_value' })
    await service.keyScope()
    assert.equal(fake.options!.accessKey, 'pxk_direct_test_value')
    assert.equal(fake.options!.accessKeyFile, undefined)
  })

  it('redacts an inline key for the life of the process', () => {
    const registry = new SecretRegistry(-1) // anything registered with a TTL expires at once
    new WaltIdIntegration(
      { PONTUSX_ACCESS_KEY: 'inline-test-key-value', TRUSTED_NODES: [], TRUSTED_VERIFIERS: [], GAIAX_TRUSTED_ISSUERS: [] } as unknown as GatewayConfig,
      { getAddress: async () => WALLET, currentCallContext: () => undefined } as never,
      { record: async () => undefined },
      registry
    )
    assert.equal(registry.redact('key inline-test-key-value').count, 1)
  })

  it('audits a presentation with what was submitted and where: the attempt, then the outcome', async () => {
    const { service, fake, events } = setup({}, user)
    await service.credentialProvider().present(challengeFor())
    assert.equal(fake.presented.length, 1)
    assert.deepEqual(
      events.map((event) => event.outcome),
      ['requested', 'succeeded']
    )
    for (const event of events) {
      assert.equal(event.action, 'credential.presented')
      assert.deepEqual(event.credentialIds, ['cred-1'])
      assert.equal(event.verifier, 'verifier.example.com')
      assert.equal(event.requestId, 'req-1')
      assert.deepEqual(event.principal, { sub: 'user-sub-1', username: 'alice', clientId: 'worker' })
      assert.equal(event.args?.holderDid, 'did:web:org.example.com')
    }
  })

  it('writes the attempt row before the wallet submits', async () => {
    const { service, fake, events } = setup({}, user)
    let before: string[] = []
    fake.afterSelect = async () => {
      before = events.map((event) => event.outcome)
    }
    await service.credentialProvider().present(challengeFor())
    assert.deepEqual(before, ['requested'])
  })

  it('declines the presentation when the attempt cannot be audited', async () => {
    const { service, fake, events } = setup({}, user)
    fake.auditFails = (event) => event.outcome === 'requested'
    await assert.rejects(service.credentialProvider().present(challengeFor()), /could not be audited/)
    assert.equal(fake.submitted, 0, 'nothing was submitted')
    assert.equal(events.length, 1)
    assert.equal(events[0].outcome, 'denied')
    assert.equal(events[0].credentialIds, undefined)
  })

  it('throws the presentation error, not the audit error, when the outcome cannot be audited', async () => {
    const { service, fake } = setup()
    fake.auditFails = (event) => event.outcome === 'failed'
    fake.afterSelect = async () => {
      throw new Error('The verifier rejected the presentation.')
    }
    await assert.rejects(service.credentialProvider().present(challengeFor()), /verifier rejected/)

    fake.auditFails = () => true
    const node = { nodeUri: 'https://other.example.com' } as OceanNodeClient
    await assert.rejects(service.credentialProvider().present(challengeFor({ node })), /not a trusted node/)
  })

  it('reports an explicit verifier refusal while the SSI session is still pending and preserves other wallet failures', async () => {
    const { service, fake } = setup()
    const { serviceId, consumerAddress, sessionId, redirectUri, verifierHost, dcql, node, asset } = challengeFor()
    let statusReads = 0
    const request = {
      consumerAddress,
      serviceId,
      asset: {
        id: asset.id, version: '5.0.0', credentialSubject: {
          services: [{ id: serviceId }], credentials: { allow: [{ type: 'SSIpolicyV2', values: [] }] }
        }
      } as unknown as CredentialChallenge['asset'],
      node: {
        nodeUri: node.nodeUri,
        policySessionAddress: (address: string) => address,
        getSsiCapabilities: async () => ({ enabled: true, verifierPublicHost: verifierHost }),
        ssiInitiate: async () => ({ required: true, consumerAddress, sessionId, requestUri: redirectUri, dcql }),
        ssiStatus: async () => {
          statusReads++
          return { status: 'pending', results: [] }
        }
      } as unknown as OceanNodeClient
    }
    const resolver = new PolicySessionResolver({ credentials: service.credentialProvider() })
    const resolve = () => resolver.resolveSession(request)
    const rejected = new CredentialPresentationError('Rejected', undefined, 'verifier-rejected')
    fake.afterSelect = async () => { throw rejected }
    await assert.rejects(resolve, (error) =>
      error instanceof PolicyDeniedError && error.source === 'ssi' && error.cause === rejected
    )
    assert.equal(statusReads, 1)

    const failed = new CredentialPresentationError('Wallet failed', undefined, 'wallet-failed')
    fake.afterSelect = async () => { throw failed }
    await assert.rejects(resolve, (error) => error === failed)
    assert.equal(statusReads, 1)
  })

  it('refuses an untrusted node before the wallet is asked, and audits the refusal', async () => {
    const { service, fake, events } = setup()
    const node = { nodeUri: 'https://other.example.com' } as OceanNodeClient
    await assert.rejects(service.credentialProvider().present(challengeFor({ node })), /not a trusted node/)
    assert.equal(fake.presented.length, 0)
    assert.equal(fake.options, undefined, 'the key is not even loaded')
    assert.equal(events[0].outcome, 'denied')
  })

  it('records a failure after submitting as failed, with the credentials that may have left', async () => {
    const { service, events } = setup()
    service.fake.afterSelect = async () => {
      throw new Error('The verifier rejected the presentation.')
    }
    await assert.rejects(service.credentialProvider().present(challengeFor()), /verifier rejected/)
    assert.deepEqual(
      events.map((event) => event.outcome),
      ['requested', 'failed']
    )
    assert.deepEqual(events[1].credentialIds, ['cred-1'])
  })

  it('refuses an untrusted node in prepare, before nautilus opens a session or a token is asked', async () => {
    const { service, fake, events } = setup({}, user)
    const node = { nodeUri: 'https://other.example.com' } as OceanNodeClient
    const context = { asset: { id: 'did:ope:x' }, serviceId: 'svc-1', consumerAddress: WALLET, node } as never
    await assert.rejects(service.credentialProvider().prepare!(context), /not a trusted node/)
    assert.equal(fake.options, undefined, 'the key is not even loaded')
    assert.equal(events[0].outcome, 'denied')
    assert.equal(events[0].requestId, 'req-1')
  })

  it('reuses the key scope for a short while, and asks again after a failure', async () => {
    const { service, fake } = setup()
    let asked = 0
    fake.account = async () => {
      asked++
      if (asked === 1) throw new Error('rate_limited')
      return account()
    }
    await assert.rejects(service.keyScope(), /rate_limited/)
    await service.keyScope()
    await service.keyScope()
    await service.health()
    assert.equal(asked, 2)
  })

  it('reports the key scope and a healthy key', async () => {
    const { service } = setup()
    const scope = await service.keyScope()
    assert.deepEqual(scope.credentialIds, ['cred-1'])
    assert.equal('tokenExpiresAt' in scope, false)
    const health = await service.health()
    assert.equal(health.ok, true, health.detail)
    assert.match(health.detail, /ak_01TEST .*wallet wallet-1 for 0x1B08/)
  })

  it('is unhealthy for a key that may not present or has no credentials, and warns about expiry', async () => {
    const { service, fake } = setup()
    fake.account = async () =>
      account({ scopes: [], credentialIds: [], unboundRequests: false, expiresAt: new Date(Date.now() + 86_400_000).toISOString() })
    const health = await service.health()
    assert.equal(health.ok, false)
    assert.match(health.detail, /may not present/)
    assert.match(health.detail, /no credentials/)
    assert.match(health.detail, /expires .*rotate/)
    assert.match(health.detail, /unbound requests/)
  })

  it('is unhealthy when the gateway refuses the key', async () => {
    const { service, fake } = setup()
    fake.account = async () => {
      throw new Error('The gateway refused the access key (key_revoked).')
    }
    assert.deepEqual(await service.health(), { ok: false, detail: 'The gateway refused the access key (key_revoked).' })
  })

  it('ends the live token on shutdown', async () => {
    const { service, fake } = setup()
    await service.onModuleDestroy()
    assert.equal(fake.revoked, 0, 'nothing to end before first use')
    await service.keyScope()
    await service.onModuleDestroy()
    assert.equal(fake.revoked, 1)
  })
})

// ---------------------------------------------------------------------------------------------
// With nautilus's real access-key client, against a fake wallet UI API gateway.

const BASE62 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'

/** A well-formed test key (`pxk_<16 base32>_<43 base62><6 base62 CRC-32>`); it opens nothing. */
function testAccessKey(): string {
  const body = `pxk_${'a2b3c4d5e6f7g2h3'}_${'T'.repeat(43)}`
  let value = crc32(body)
  let checksum = ''
  for (let i = 0; i < 6; i++) {
    checksum = BASE62[value % 62] + checksum
    value = Math.floor(value / 62)
  }
  return body + checksum
}

class RealClientIntegration extends WaltIdIntegration {
  constructor(
    config: Partial<GatewayConfig>,
    private readonly fetchImpl: typeof fetch,
    context?: SignerCallContext
  ) {
    super(
      {
        TRUSTED_NODES: ['https://node.example.com'],
        TRUSTED_VERIFIERS: ['verifier.example.com'],
        GAIAX_TRUSTED_ISSUERS: [],
        ALLOW_INSECURE_HTTP: false,
        PONTUSX_WALLET_URL: 'https://wallet.example.com',
        ...config
      } as GatewayConfig,
      { getAddress: async () => WALLET, currentCallContext: () => context } as never,
      { record: async () => undefined },
      new SecretRegistry()
    )
  }

  protected override createProvider(options: WalletApi2AccessKeyOptions): AccessKeyProvider {
    return super.createProvider({ ...options, fetchImpl: this.fetchImpl })
  }
}

describe('WaltIdIntegration with nautilus\'s access-key client', () => {
  it('exchanges the key from the mounted file at the gateway and reads the key scope', async () => {
    const key = testAccessKey()
    const dir = mkdtempSync(join(tmpdir(), 'access-key-'))
    const file = join(dir, 'pontusx-access-key')
    writeFileSync(file, `${key}\n`)

    const calls: Array<{ url: string; method: string; headers: Headers; body: string }> = []
    const token = `pxt_${'Q'.repeat(43)}`
    const fetchImpl = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = String(input)
      const call = { url, method: init?.method ?? 'GET', headers: new Headers(init?.headers), body: String(init?.body ?? '') }
      calls.push(call)
      const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200, headers: { 'content-type': 'application/json' } })
      if (url.endsWith('/auth/access-key/token'))
        return json({
          access_token: token,
          token_type: 'DPoP',
          expires_in: 600,
          scope: 'present',
          wallet_id: 'wallet-1',
          address: WALLET,
          organization: 'acme',
          token_id: 'tok-1'
        })
      if (url.endsWith('/auth/account'))
        return json({ ...account(), keyId: 'ak_a2b3c4d5e6f7g2h3' })
      if (url.endsWith('/auth/access-key/revoke')) return new Response(null, { status: 200 })
      return new Response(JSON.stringify({ error: 'not_found' }), { status: 404 })
    }) as typeof fetch

    const service = new RealClientIntegration({ PONTUSX_ACCESS_KEY_FILE: file, PONTUSX_ORGANIZATION: 'acme' }, fetchImpl, user)
    const health = await service.health()
    assert.equal(health.ok, true, health.detail)
    assert.deepEqual((await service.keyScope()).credentialIds, ['cred-1'])

    const tokenCall = calls.find((call) => call.url.endsWith('/auth/access-key/token'))
    assert.ok(tokenCall, 'a token was requested')
    assert.equal(tokenCall.url, 'https://wallet.example.com/api/gateway/auth/access-key/token')
    const form = new URLSearchParams(tokenCall.body)
    assert.equal(form.get('scope'), 'present')
    assert.equal(form.get('address')?.toLowerCase(), WALLET.toLowerCase(), 'pinned to the organisation wallet')
    assert.ok(tokenCall.headers.get('dpop'), 'the token request carries a DPoP proof')

    const accountCall = calls.find((call) => call.url.endsWith('/auth/account'))
    assert.ok(accountCall)
    assert.equal(accountCall.headers.get('authorization'), `DPoP ${token}`)
    assert.ok(accountCall.headers.get('dpop'))
    assert.equal(accountCall.headers.get('x-access-key-actor'), 'user-sub-1')

    // The key goes only into the body of the token request: never into a URL or a header.
    for (const call of calls) {
      assert.ok(!call.url.includes(key))
      call.headers.forEach((value) => assert.ok(!value.includes(key)))
      if (!call.url.endsWith('/auth/access-key/token')) assert.ok(!call.body.includes(key))
    }

    await service.onModuleDestroy()
    assert.ok(calls.some((call) => call.url.endsWith('/auth/access-key/revoke')), 'the token is revoked on shutdown')
  })

  it('refuses a malformed key before anything is sent', async () => {
    let sent = 0
    const fetchImpl = (async () => {
      sent++
      return new Response(null, { status: 500 })
    }) as typeof fetch
    const service = new RealClientIntegration({ PONTUSX_ACCESS_KEY: 'pxk_cut-off' }, fetchImpl)
    const health = await service.health()
    assert.equal(health.ok, false)
    assert.match(health.detail, /access key/i)
    assert.ok(!health.detail.includes('pxk_cut-off'))
    assert.equal(sent, 0)
  })
})
