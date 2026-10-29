import type { LoggerService } from '@nestjs/common'
import { type Logger, type LogFn, pino } from 'pino'
import { guardOutput, SecretRegistry } from '../../libs/secrets/index.js'

/** Never logged, whatever object they appear in. Request bodies are not logged at all. */
const REDACT_PATHS = [
  'authorization',
  '*.authorization',
  'headers.authorization',
  'req.headers.authorization',
  'req.headers.cookie',
  'body',
  '*.body',
  'rawMessage',
  '*.rawMessage',
  'privateKey',
  '*.privateKey',
  'token',
  '*.token',
  'BAO_TOKEN',
  'LOCAL_PRIVATE_KEY'
]

/**
 * The signer's JSON logger. Besides path redaction, every log call passes through the
 * secret guard: the Bao token and a local key (registered at startup) and anything shaped
 * like a JWT, bearer value or PEM key is replaced before it is written.
 */
export function createLogger(level: string, registry = new SecretRegistry()): Logger {
  return pino({
    level,
    base: { service: 'nautilus-signer' },
    redact: { paths: REDACT_PATHS, censor: '[REDACTED]' },
    hooks: {
      logMethod(args, method) {
        const { value } = guardOutput(args as unknown[], registry)
        return (method as (...a: unknown[]) => void).apply(this, value)
      }
    }
  })
}

/** Routes Nest's own log lines (bootstrap, route mapping) into pino. */
export class NestPinoLogger implements LoggerService {
  constructor(private readonly pinoLog: Logger) {}

  private write(fn: LogFn, message: unknown, params: unknown[]) {
    const context = params.length ? params[params.length - 1] : undefined
    fn.call(this.pinoLog, { context: typeof context === 'string' ? context : undefined }, String(message))
  }

  log(message: unknown, ...params: unknown[]) {
    this.write(this.pinoLog.info, message, params)
  }

  error(message: unknown, ...params: unknown[]) {
    this.write(this.pinoLog.error, message, params)
  }

  warn(message: unknown, ...params: unknown[]) {
    this.write(this.pinoLog.warn, message, params)
  }

  debug(message: unknown, ...params: unknown[]) {
    this.write(this.pinoLog.debug, message, params)
  }

  verbose(message: unknown, ...params: unknown[]) {
    this.write(this.pinoLog.trace, message, params)
  }

  fatal(message: unknown, ...params: unknown[]) {
    this.write(this.pinoLog.fatal, message, params)
  }
}
