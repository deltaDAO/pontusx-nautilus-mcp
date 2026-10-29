import { type DynamicModule, type MiddlewareConsumer, Module, type NestModule } from '@nestjs/common'
import { APP_FILTER } from '@nestjs/core'
import type { Logger } from 'pino'
import { RequestLogMiddleware, SignerAuthGuard, SignerErrorFilter } from './http.js'
import { HealthController, SignerController } from './signer.controller.js'
import type { SigningService } from './signing.service.js'
import { type AvailableNetwork, NETWORKS, SIGNER_LOGGER, SIGNING_SERVICE, TOKEN_VERIFIER, type TokenVerifier } from './tokens.js'

export interface SignerDeps {
  signing: SigningService
  verifier: TokenVerifier
  log: Logger
  networks: AvailableNetwork[]
}

/** The signer's HTTP layer. Everything it needs is built in `main.ts` and passed in. */
@Module({})
export class SignerModule implements NestModule {
  static register(deps: SignerDeps): DynamicModule {
    return {
      module: SignerModule,
      controllers: [HealthController, SignerController],
      providers: [
        { provide: SIGNING_SERVICE, useValue: deps.signing },
        { provide: TOKEN_VERIFIER, useValue: deps.verifier },
        { provide: SIGNER_LOGGER, useValue: deps.log },
        { provide: NETWORKS, useValue: deps.networks },
        { provide: APP_FILTER, useClass: SignerErrorFilter },
        SignerAuthGuard,
        RequestLogMiddleware
      ]
    }
  }

  configure(consumer: MiddlewareConsumer) {
    consumer.apply(RequestLogMiddleware).forRoutes('{*path}')
  }
}
