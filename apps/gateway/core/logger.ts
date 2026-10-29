import type { LoggerService } from '@nestjs/common'
import { type Logger, pino } from 'pino'
import { guardOutput, type SecretRegistry } from '../../../libs/secrets/index.js'

/**
 * Paths pino blanks out before serialising. The output guard runs on top of this, so these
 * are the cheap first layer: anything that is a credential by name never gets formatted.
 */
export const REDACT_PATHS = [
  'authorization',
  'cookie',
  'password',
  'secret',
  'token',
  'value',
  'jwt',
  'headers.authorization',
  'headers.cookie',
  'req.headers.authorization',
  'req.headers.cookie',
  'res.headers["set-cookie"]',
  '*.authorization',
  '*.Authorization',
  '*.cookie',
  '*.password',
  '*.secret',
  '*.clientSecret',
  '*.client_secret',
  '*.token',
  '*.accessToken',
  '*.access_token',
  '*.refreshToken',
  '*.refresh_token',
  '*.idToken',
  '*.id_token',
  '*.privateKey',
  '*.jwt',
  '*.value'
]

/**
 * The gateway's only logger. Every record also passes through the output guard, so a value
 * registered with the SecretRegistry (or anything shaped like a credential) is redacted even
 * when it hides in a free-text message.
 */
export function createLogger(level: string, registry: SecretRegistry): Logger {
  return pino({
    level,
    base: { service: 'nautilus-mcp-gateway' },
    redact: { paths: REDACT_PATHS, censor: '[REDACTED]' },
    formatters: {
      log: (object) => guardOutput(object, registry).value
    },
    hooks: {
      logMethod(args, method) {
        const guarded = args.map((arg) => (typeof arg === 'string' ? registry.redact(arg).text : arg))
        return method.apply(this, guarded as Parameters<typeof method>)
      }
    }
  })
}

/** Routes Nest's own logging through pino. */
export class PinoNestLogger implements LoggerService {
  constructor(private readonly logger: Logger) {}

  private write(level: 'info' | 'error' | 'warn' | 'debug' | 'trace' | 'fatal', message: unknown, params: unknown[]) {
    const context = typeof params.at(-1) === 'string' ? (params.at(-1) as string) : undefined
    if (message instanceof Error) {
      this.logger[level]({ context, err: { name: message.name, message: message.message } }, message.message)
      return
    }
    if (typeof message === 'object' && message !== null) {
      this.logger[level]({ context, ...(message as Record<string, unknown>) })
      return
    }
    this.logger[level]({ context }, String(message))
  }

  log(message: unknown, ...params: unknown[]) {
    this.write('info', message, params)
  }

  error(message: unknown, ...params: unknown[]) {
    this.write('error', message, params)
  }

  warn(message: unknown, ...params: unknown[]) {
    this.write('warn', message, params)
  }

  debug(message: unknown, ...params: unknown[]) {
    this.write('debug', message, params)
  }

  verbose(message: unknown, ...params: unknown[]) {
    this.write('trace', message, params)
  }

  fatal(message: unknown, ...params: unknown[]) {
    this.write('fatal', message, params)
  }
}
