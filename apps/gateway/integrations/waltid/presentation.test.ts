import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  CredentialPresentationError,
  type OceanNodeClient,
  type WalletApi2CredentialOption,
  type WalletApi2Preview
} from '@deltadao/nautilus'
import {
  actorFor,
  defaultSelection,
  guardChallenge,
  type PresentationContext,
  type PresentationPolicy,
  presentationScope,
  selectCredentials
} from './presentation.js'
import { challengeFor, previewFor, request } from './test-fixtures.js'

const policy: PresentationPolicy = {
  trustedNodes: ['https://node.example.com'],
  trustedVerifiers: ['verifier.example.com'],
  allowInsecure: false
}

const option = (queryId: string, credentialId: string): WalletApi2CredentialOption => ({ queryId, credentialId })

function assertRequestInvalid(fn: () => unknown, pattern: RegExp) {
  assert.throws(fn, (error: unknown) => {
    assert.ok(error instanceof CredentialPresentationError)
    assert.equal(error.reason, 'request-invalid')
    assert.match(error.message, pattern)
    return true
  })
}

describe('guardChallenge', () => {
  it('accepts a trusted node asking through a trusted verifier', () => {
    assert.equal(guardChallenge(challengeFor(), policy), 'verifier.example.com')
  })

  it('refuses a node that is not on TRUSTED_NODES', () => {
    const node = { nodeUri: 'https://other-node.example.com' } as OceanNodeClient
    assertRequestInvalid(() => guardChallenge(challengeFor({ node }), policy), /not a trusted node/)
  })

  it('refuses a policy-server challenge', () => {
    assertRequestInvalid(() => guardChallenge(challengeFor({ protocol: 'policy-server' }), policy), /policy server/)
    assertRequestInvalid(() => guardChallenge(challengeFor({ protocol: undefined }), policy), /policy server/)
  })

  it('refuses a verifier host the node announces that is not trusted', () => {
    assertRequestInvalid(() => guardChallenge(challengeFor({ verifierHost: 'evil.example.com' }), policy), /not a trusted verifier/)
    assertRequestInvalid(() => guardChallenge(challengeFor({ verifierHost: 'verifier.example.com/x' }), policy), /not a trusted verifier/)
  })

  it('checks the request itself when the node announces no verifier', () => {
    assert.equal(guardChallenge(challengeFor({ verifierHost: undefined }), policy), 'verifier.example.com')
    assertRequestInvalid(
      () => guardChallenge(challengeFor({ verifierHost: undefined, redirectUri: request('evil.example.com') }), policy),
      /not a trusted verifier/
    )
  })
})

describe('defaultSelection', () => {
  const matches = { a: [option('a', 'cred-a1'), option('a', 'cred-a2')], b: [option('b', 'cred-b1')] }

  it('takes the first satisfiable option of each requirement, and the first match of each query', () => {
    const preview = previewFor({ credentialRequirements: [{ options: [['c'], ['a', 'b']] }] })
    assert.deepEqual({ ...(defaultSelection(preview, matches, undefined) as { selection: object }).selection }, {
      a: ['cred-a1'],
      b: ['cred-b1']
    })
  })

  it('falls back to the DCQL query when the preview names no requirements', () => {
    const dcql = { credentials: [{ id: 'a', format: 'jwt_vc_json' as const }] }
    assert.deepEqual({ ...(defaultSelection(previewFor(), matches, dcql) as { selection: object }).selection }, { a: ['cred-a1'] })
    const sets = { ...dcql, credential_sets: [{ options: [['b']] }, { options: [['c']], required: false }] }
    assert.deepEqual({ ...(defaultSelection(previewFor(), matches, sets) as { selection: object }).selection }, { b: ['cred-b1'] })
  })

  it('names what is missing', () => {
    const preview = previewFor({ credentialRequirements: [{ options: [['c'], ['d']] }] })
    assert.deepEqual(defaultSelection(preview, matches, undefined), { missing: [['c'], ['d']] })
  })
})

describe('selectCredentials', () => {
  const matches = { legal_person: [option('legal_person', 'cred-1')] }
  const run = (preview: WalletApi2Preview, context: PresentationContext = { challenge: challengeFor(), attempts: [] }) =>
    presentationScope.run(context, () => selectCredentials(matches, preview, policy))

  it('records the attempt before returning the selection', async () => {
    const context: PresentationContext = { challenge: challengeFor(), attempts: [] }
    const selection = await run(previewFor(), context)
    assert.deepEqual({ ...selection }, { legal_person: ['cred-1'] })
    assert.deepEqual(context.attempts, [
      { credentialIds: ['cred-1'], verifier: 'verifier.example.com', holderDid: 'did:web:org.example.com' }
    ])
  })

  it('refuses a response_uri off TRUSTED_VERIFIERS, without recording an attempt', async () => {
    const context: PresentationContext = { challenge: challengeFor(), attempts: [] }
    await assert.rejects(run(previewFor({ responseUri: 'https://evil.example.com/verify' }), context), /not a trusted verifier/)
    await assert.rejects(run(previewFor({ responseUri: 'http://verifier.example.com/verify' }), context), /https/)
    await assert.rejects(run(previewFor({ responseUri: undefined }), context), /no response_uri/)
    assert.deepEqual(context.attempts, [])
  })

  it('reports credentials missing from the key scope', async () => {
    const challenge = challengeFor({ dcql: { credentials: [{ id: 'service_offering', format: 'jwt_vc_json' }] } })
    await assert.rejects(run(previewFor(), { challenge, attempts: [] }), (error: unknown) => {
      assert.ok(error instanceof CredentialPresentationError)
      assert.equal(error.reason, 'no-matching-credential')
      assert.match(error.message, /service_offering/)
      return true
    })
  })

  it('refuses outside a gateway presentation', async () => {
    await assert.rejects(selectCredentials(matches, previewFor(), policy), /outside a gateway presentation/)
  })
})

describe('actorFor', () => {
  it('passes an opaque subject id', () => {
    assert.equal(actorFor('2f1d6f2e-3c1b-4b9e-9a51-0c8f3f7d1e22'), '2f1d6f2e-3c1b-4b9e-9a51-0c8f3f7d1e22')
  })

  it('drops anything nautilus would refuse, so a presentation never fails on attribution', () => {
    for (const value of [undefined, '', '   ', 'ü-user', 'x'.repeat(129), 'pxk_abc', 'PXT_abc', 'eyJa.eyJb.sig'])
      assert.equal(actorFor(value), undefined, String(value))
  })
})
