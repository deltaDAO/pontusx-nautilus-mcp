import 'reflect-metadata'
import type { NestApplicationOptions } from '@nestjs/common'
import { NestFactory } from '@nestjs/core'
import type { NestExpressApplication } from '@nestjs/platform-express'
import { NestPinoLogger } from './logger.js'
import { type SignerDeps, SignerModule } from './signer.module.js'

export const API_PREFIX = 'api/v1'

/** Builds the signer HTTP app (not yet listening). Used by `main.ts` and the tests. */
export async function createSignerApp(
  deps: SignerDeps,
  httpsOptions?: NestApplicationOptions['httpsOptions']
): Promise<NestExpressApplication> {
  const app = await NestFactory.create<NestExpressApplication>(SignerModule.register(deps), {
    logger: new NestPinoLogger(deps.log),
    bodyParser: false,
    httpsOptions
  })
  app.useBodyParser('json', { limit: '3mb' })
  app.setGlobalPrefix(API_PREFIX)
  app.disable('x-powered-by')
  app.enableShutdownHooks()
  return app
}
