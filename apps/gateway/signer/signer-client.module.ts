import { Global, Module } from '@nestjs/common'
import { JsonRpcProvider } from 'ethers'
import { createFetch } from '../../../libs/http/tls-fetch.js'
import { GATEWAY_CONFIG, type GatewayConfig, SECRET_REGISTRY, type SecretRegistry, WALLET_SIGNER } from '../contracts.js'
import { SignerClient } from './signer-client.js'

/**
 * `WALLET_SIGNER`: the organisation wallet as an ethers Signer, backed by the separate
 * signer service over mTLS with a Keycloak client-credentials token.
 */
@Global()
@Module({
  providers: [
    {
      provide: WALLET_SIGNER,
      inject: [GATEWAY_CONFIG, SECRET_REGISTRY],
      useFactory: (config: GatewayConfig, registry: SecretRegistry) => {
        registry.register(config.KEYCLOAK_SIGNER_CLIENT_SECRET, { permanent: true })
        // cacheTimeout -1: nautilus polls for receipts and nonces; a cached answer is stale.
        const provider = new JsonRpcProvider(config.RPC_URL, config.CHAIN_ID, { cacheTimeout: -1 })
        return new SignerClient(
          {
            signerUrl: config.SIGNER_URL,
            chainId: config.CHAIN_ID,
            issuer: config.KEYCLOAK_ISSUER,
            clientId: config.KEYCLOAK_SIGNER_CLIENT_ID,
            clientSecret: config.KEYCLOAK_SIGNER_CLIENT_SECRET,
            signerFetch: createFetch({
              cert: config.SIGNER_TLS_CERT,
              key: config.SIGNER_TLS_KEY,
              ca: config.SIGNER_TLS_CA
            })
          },
          provider
        )
      }
    }
  ],
  exports: [WALLET_SIGNER]
})
export class SignerClientModule {}
