import { randomUUID } from 'node:crypto'
import {
  type ArgumentsHost,
  BadRequestException,
  type CanActivate,
  Catch,
  type ExceptionFilter,
  type ExecutionContext,
  HttpException,
  Inject,
  Injectable,
  type NestMiddleware,
  UnauthorizedException
} from '@nestjs/common'
import { isError } from 'ethers'
import type { NextFunction, Request, Response } from 'express'
import type { Logger } from 'pino'
import { RequestValidationError } from './dto.js'
import { type CallContext, PolicyRejection, RateLimited } from './signing.service.js'
import { SIGNER_LOGGER, TOKEN_VERIFIER, type TokenVerifier } from './tokens.js'

export type SignerRequest = Request & { requestId?: string; callContext?: CallContext }

const REQUEST_ID = /^[A-Za-z0-9._:-]{1,128}$/
/** A Keycloak username, user id or email; nothing that could forge a log line. */
const ON_BEHALF_OF = /^[\p{L}\p{N}@._+:-]{1,256}$/u

/** The gateway URI-encodes each field so delimiters in a username remain unambiguous. */
function validCallerHeader(header: string): boolean {
  if (ON_BEHALF_OF.test(header)) return true
  const fields = /^sub=([^;]+);username=([^;]+)$/.exec(header)
  if (!fields) return false
  try {
    return fields.slice(1).every((encoded) => {
      const value = decodeURIComponent(encoded)
      return value.length <= 256 && !/[\p{Cc}\p{Zl}\p{Zp}]/u.test(value) && encodeURIComponent(value) === encoded
    })
  } catch {
    return false
  }
}

function pathOf(req: Request) {
  return req.originalUrl.split('?')[0]
}

/**
 * Runs first on every request: assigns the request id (the caller's `X-Request-Id` when it
 * is well-formed, so signer and gateway logs correlate) and writes one access log line per
 * response. Bodies and query strings are never logged.
 */
@Injectable()
export class RequestLogMiddleware implements NestMiddleware {
  constructor(@Inject(SIGNER_LOGGER) private readonly log: Logger) {}

  use(req: SignerRequest, res: Response, next: NextFunction) {
    const header = req.headers['x-request-id']
    req.requestId = typeof header === 'string' && REQUEST_ID.test(header) ? header : randomUUID()
    res.setHeader('x-request-id', req.requestId)
    const started = process.hrtime.bigint()
    res.on('finish', () => {
      const path = pathOf(req)
      const entry = {
        requestId: req.requestId,
        clientId: req.callContext?.clientId,
        onBehalfOf: req.callContext?.onBehalfOf,
        method: req.method,
        path,
        status: res.statusCode,
        ms: Number((process.hrtime.bigint() - started) / 1_000_000n)
      }
      if (path.endsWith('/health')) this.log.debug(entry, 'request')
      else this.log.info(entry, 'request')
    })
    next()
  }
}

/**
 * Bearer token from Keycloak, checked for issuer, audience (`SIGNER_AUDIENCE`) and calling
 * client (`azp` in `SIGNER_ALLOWED_CLIENTS`). Any `walletId` claim is ignored: the signer
 * has one configured wallet.
 */
@Injectable()
export class SignerAuthGuard implements CanActivate {
  constructor(
    @Inject(TOKEN_VERIFIER) private readonly verifier: TokenVerifier,
    @Inject(SIGNER_LOGGER) private readonly log: Logger
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const req = context.switchToHttp().getRequest<SignerRequest>()
    const requestId = req.requestId ?? randomUUID()
    const header = req.headers.authorization
    const match = typeof header === 'string' ? /^Bearer\s+(\S+)$/i.exec(header) : null
    if (!match) throw new UnauthorizedException('a bearer token is required')

    let clientId: string
    try {
      clientId = (await this.verifier.verify(match[1])).clientId
    } catch (error) {
      this.log.warn({ requestId, reason: (error as Error).message }, 'caller rejected')
      throw new UnauthorizedException('invalid or unauthorised token')
    }

    const onBehalfOf = req.headers['x-on-behalf-of']
    if (onBehalfOf !== undefined && (typeof onBehalfOf !== 'string' || !validCallerHeader(onBehalfOf)))
      throw new BadRequestException('malformed X-On-Behalf-Of header')

    req.callContext = { requestId, clientId, onBehalfOf: onBehalfOf || undefined }
    return true
  }
}

/**
 * One error shape for every failure: `{ error, reason, requestId }`. Policy refusals are
 * 403, rate limits 429, validation errors 400, reverts 422. Messages never contain request
 * bodies; unexpected errors are logged and returned as a bare 500.
 */
@Catch()
export class SignerErrorFilter implements ExceptionFilter {
  constructor(@Inject(SIGNER_LOGGER) private readonly log: Logger) {}

  catch(error: unknown, host: ArgumentsHost) {
    const req = host.switchToHttp().getRequest<SignerRequest>()
    const res = host.switchToHttp().getResponse<Response>()
    const requestId = req.requestId
    const send = (status: number, error: string, reason?: string) =>
      res.status(status).json(reason === undefined ? { error, requestId } : { error, reason, requestId })

    if (error instanceof RateLimited) return send(429, 'rate_limited', error.message)
    if (error instanceof PolicyRejection) return send(403, 'policy_rejection', error.message)
    if (error instanceof RequestValidationError) return send(400, 'invalid_request', error.message)
    const parserError = error as { type?: string }
    if (parserError?.type === 'entity.parse.failed') return send(400, 'invalid_request', 'malformed JSON body')
    if (parserError?.type === 'entity.too.large') return send(413, 'invalid_request', 'request body too large')
    if (error instanceof HttpException) {
      const status = error.getStatus()
      const kind = status === 401 ? 'unauthorized' : status === 404 ? 'not_found' : status === 400 ? 'invalid_request' : 'http_error'
      return send(status, kind, error.message)
    }
    if (isError(error, 'CALL_EXCEPTION')) {
      this.log.warn({ requestId, err: error.shortMessage }, 'transaction would revert')
      return send(422, 'execution_reverted', error.shortMessage)
    }

    // ethers puts the request (including calldata) into `message`; `shortMessage` omits it.
    const message = (error as { shortMessage?: string })?.shortMessage ?? (error as Error)?.message ?? String(error)
    this.log.error({ requestId, path: pathOf(req), err: message }, 'request failed')
    return send(500, 'internal_error')
  }
}
