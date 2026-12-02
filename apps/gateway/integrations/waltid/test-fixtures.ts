import type { CredentialChallenge, OceanNodeClient, WalletApi2Preview } from '@deltadao/nautilus'

/** Test fixtures for the wallet-api2 presentation: a challenge and a preview as nautilus passes them. */

export const request = (host = 'verifier.example.com') =>
  `openid4vp://?client_id=${encodeURIComponent(`x509_san_dns:${host}`)}&request_uri=${encodeURIComponent(`https://${host}/openid4vc/request/abc`)}`

export const challengeFor = (overrides: Partial<CredentialChallenge> = {}): CredentialChallenge =>
  ({
    protocol: 'oid4vp',
    asset: { id: `did:ope:${'ab'.repeat(32)}` },
    serviceId: 'svc-1',
    consumerAddress: '0x1B083D8584dd3e6Ff37d04a6e7e82b5F622f3985',
    node: { nodeUri: 'https://node.example.com' } as OceanNodeClient,
    sessionId: 'session-1',
    redirectUri: request(),
    dcql: { credentials: [{ id: 'legal_person', format: 'jwt_vc_json' }] },
    verifierHost: 'verifier.example.com',
    ...overrides
  }) as unknown as CredentialChallenge

export const previewFor = (overrides: Partial<WalletApi2Preview> = {}): WalletApi2Preview =>
  ({
    valid: true,
    responseUri: 'https://verifier.example.com/openid4vc/verify/abc',
    transactionData: [],
    credentialOptions: [],
    credentialRequirements: [],
    holder: { did: 'did:web:org.example.com' },
    ...overrides
  }) as unknown as WalletApi2Preview
