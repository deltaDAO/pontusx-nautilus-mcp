import 'reflect-metadata'
import { NestFactory } from '@nestjs/core'
import type { NestExpressApplication } from '@nestjs/platform-express'
import type { Logger } from 'pino'
import { AppModule } from './app.module.js'
import { GATEWAY_CONFIG, type GatewayConfig, LOGGER } from './contracts.js'
import { JobWorker } from './core/jobs/job-worker.js'
import { PinoNestLogger } from './core/logger.js'
import { hostOriginGuard } from './core/mcp/host-origin.js'
import { MCP_MAX_BODY } from './core/mcp/mcp.controller.js'

async function bootstrap(): Promise<void> {
  const app = await NestFactory.create<NestExpressApplication>(AppModule, { bodyParser: false, bufferLogs: true })
  const config = app.get<GatewayConfig>(GATEWAY_CONFIG)
  const logger = app.get<Logger>(LOGGER)
  app.useLogger(new PinoNestLogger(logger))

  app.disable('x-powered-by')
  // Exactly one reverse proxy (the ingress) in front of the gateway.
  app.set('trust proxy', 1)
  app.use(hostOriginGuard(config.PUBLIC_URL))
  app.useBodyParser('json', { limit: MCP_MAX_BODY })
  // Form posts of the web pages (a VC JWT is the largest value).
  app.useBodyParser('urlencoded', { limit: '96kb', extended: false })
  app.enableShutdownHooks()

  await app.listen(config.PORT)
  app.get(JobWorker).start()
  logger.info({ port: config.PORT, publicUrl: config.PUBLIC_URL }, 'gateway listening')
}

bootstrap().catch((error: Error) => {
  // Configuration errors list every invalid key; nothing secret is in them.
  process.stderr.write(`${JSON.stringify({ level: 'fatal', msg: 'gateway failed to start', err: error.message })}\n`)
  process.exit(1)
})
