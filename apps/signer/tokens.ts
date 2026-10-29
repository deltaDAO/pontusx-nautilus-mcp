import type { Principal } from '../../libs/oidc/index.js'

// Injection tokens of the signer app. Providers are registered by `SignerModule.register`.
export const SIGNING_SERVICE = Symbol('SIGNING_SERVICE') // SigningService
export const TOKEN_VERIFIER = Symbol('TOKEN_VERIFIER') // TokenVerifier
export const SIGNER_LOGGER = Symbol('SIGNER_LOGGER') // pino Logger
export const NETWORKS = Symbol('NETWORKS') // AvailableNetwork[]

/**
 * The signer serves exactly one wallet. signer-server clients expect a `walletId`, so it is
 * always 1; a `walletId` claim in the caller's token is ignored.
 */
export const WALLET_ID = 1

export interface AvailableNetwork {
  chainId: number
  name?: string
}

/** What the auth guard needs from the Keycloak verifier (a fake in tests). */
export interface TokenVerifier {
  verify(token: string): Promise<Principal>
}
