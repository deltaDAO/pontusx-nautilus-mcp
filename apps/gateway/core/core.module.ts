import { Global, Module } from '@nestjs/common'
import { gatewayConfigSchema, loadConfig } from '../../../libs/config/index.js'
import { connect } from '../../../libs/db/index.js'
import { SecretRegistry } from '../../../libs/secrets/index.js'
import {
  APP_DB,
  AUDIT,
  AUDIT_READER_DB,
  AUDIT_WRITER_DB,
  EXECUTORS,
  GATEWAY_CONFIG,
  type GatewayConfig,
  JOBS,
  LOGGER,
  SECRET_REGISTRY,
  TOOLS
} from '../contracts.js'
import { AuditRecorderService } from './audit.recorder.js'
import { DatabaseLifecycle } from './database.js'
import { HealthController } from './health.controller.js'
import { ExecutorRegistryService } from './jobs/executor-registry.js'
import { JobWorker } from './jobs/job-worker.js'
import { JobServiceImpl } from './jobs/job.service.js'
import { SpendPolicy } from './jobs/spend-policy.js'
import { createLogger } from './logger.js'
import { McpAuth } from './mcp/mcp-auth.js'
import { McpController, WellKnownController } from './mcp/mcp.controller.js'
import { ToolRegistryService } from './mcp/tool-registry.js'
import { Peers } from './peers.js'
import { CoreTools } from './tools/core-tools.js'
import { AuthController, OidcLogin } from './web/auth.controller.js'
import { AdminPageController, ConfirmPageController, SecretPageController } from './web/pages.controller.js'
import { SessionService } from './web/session.js'

/**
 * The gateway's platform: configuration, databases, logging, the output guard registry,
 * audit, the MCP endpoint and tool registry, jobs and the worker, web pages and health.
 * Global, so feature modules inject its tokens without importing it.
 */
@Global()
@Module({
  controllers: [
    McpController,
    WellKnownController,
    HealthController,
    AuthController,
    ConfirmPageController,
    SecretPageController,
    AdminPageController
  ],
  providers: [
    { provide: GATEWAY_CONFIG, useFactory: () => loadConfig(gatewayConfigSchema) },
    { provide: SECRET_REGISTRY, useFactory: () => new SecretRegistry() },
    {
      provide: LOGGER,
      useFactory: (config: GatewayConfig, registry: SecretRegistry) => createLogger(config.LOG_LEVEL, registry),
      inject: [GATEWAY_CONFIG, SECRET_REGISTRY]
    },
    { provide: APP_DB, useFactory: (config: GatewayConfig) => connect(config.DATABASE_URL), inject: [GATEWAY_CONFIG] },
    {
      provide: AUDIT_WRITER_DB,
      useFactory: (config: GatewayConfig) => connect(config.AUDIT_DATABASE_URL, 4),
      inject: [GATEWAY_CONFIG]
    },
    {
      provide: AUDIT_READER_DB,
      useFactory: (config: GatewayConfig) =>
        config.AUDIT_READER_DATABASE_URL ? connect(config.AUDIT_READER_DATABASE_URL, 2) : undefined,
      inject: [GATEWAY_CONFIG]
    },
    DatabaseLifecycle,
    Peers,
    AuditRecorderService,
    { provide: AUDIT, useExisting: AuditRecorderService },
    ToolRegistryService,
    { provide: TOOLS, useExisting: ToolRegistryService },
    SpendPolicy,
    JobServiceImpl,
    { provide: JOBS, useExisting: JobServiceImpl },
    ExecutorRegistryService,
    { provide: EXECUTORS, useExisting: ExecutorRegistryService },
    JobWorker,
    McpAuth,
    SessionService,
    OidcLogin,
    CoreTools
  ],
  exports: [
    GATEWAY_CONFIG,
    APP_DB,
    AUDIT_WRITER_DB,
    AUDIT_READER_DB,
    SECRET_REGISTRY,
    LOGGER,
    AUDIT,
    TOOLS,
    JOBS,
    EXECUTORS,
    JobWorker
  ]
})
export class CoreModule {}
