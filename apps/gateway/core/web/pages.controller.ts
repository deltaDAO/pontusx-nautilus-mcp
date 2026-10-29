import { randomUUID } from 'node:crypto'
import { Controller, Get, Inject, Param, Post, Req, Res } from '@nestjs/common'
import type { Request, Response } from 'express'
import type { Logger } from 'pino'
import { guardOutput, type SecretRegistry } from '../../../../libs/secrets/index.js'
import {
  AUDIT,
  type AuditRecorder,
  GATEWAY_CONFIG,
  type GatewayConfig,
  LOGGER,
  type Principal,
  SECRET_REGISTRY
} from '../../contracts.js'
import { CONFIRMATION_WINDOW_MS, JobServiceImpl, tokenMatches } from '../jobs/job.service.js'
import { Peers } from '../peers.js'
import { requireSession } from './auth.controller.js'
import { csrfField, definitionList, html, sendMessage, sendPage } from './html.js'
import { SessionService, type WebSession } from './session.js'

type Body = Record<string, unknown>
const field = (req: Request, name: string): string => {
  const value = (req.body as Body | undefined)?.[name]
  return typeof value === 'string' ? value : ''
}
const query = (req: Request, name: string): string => {
  const value = req.query[name]
  return typeof value === 'string' ? value : ''
}

/** The human approves or rejects a queued write. Only the requester's `sub` may decide. */
@Controller('confirm')
export class ConfirmPageController {
  constructor(
    @Inject(SessionService) private readonly sessions: SessionService,
    @Inject(JobServiceImpl) private readonly jobs: JobServiceImpl,
    @Inject(SECRET_REGISTRY) private readonly registry: SecretRegistry,
    @Inject(LOGGER) private readonly logger: Logger
  ) {}

  @Get(':jobId')
  async show(@Param('jobId') jobId: string, @Req() req: Request, @Res() res: Response): Promise<void> {
    const session = await requireSession(this.sessions, req, res)
    if (!session) return
    const user = session.principal.username
    await this.jobs.expireStale().catch(() => undefined)
    const job = await this.jobs.find(jobId)
    // The same answer for "no such job" and "someone else's job".
    if (!job || job.requestedBySub !== session.principal.sub) {
      sendMessage(res, 403, 'Not your request', 'This confirmation link belongs to another user or does not exist.', 'error', user)
      return
    }
    const token = query(req, 't')
    const awaiting = job.status === 'awaiting_confirmation'
    if (awaiting && !tokenMatches(token, job.confirmTokenHash)) {
      sendMessage(res, 403, 'Link no longer valid', 'This link was replaced by a newer one. Use the latest link from your agent.', 'error', user)
      return
    }

    const summary = guardOutput(job.summary, this.registry).value
    const expiresAt = new Date(job.createdAt.getTime() + CONFIRMATION_WINDOW_MS)
    const details = definitionList({
      Operation: job.kind,
      Status: job.status,
      'Requested by': `${job.requestedByUsername} (via ${job.clientId})`,
      'Requested at': job.createdAt.toISOString(),
      'Spend estimate': `${job.spendEstimate} (smallest unit of the payment token)`,
      ...(awaiting ? { 'Expires at': expiresAt.toISOString() } : {}),
      ...(job.error ? { Error: guardOutput(job.error, this.registry).value } : {})
    })

    const form = awaiting
      ? html`<div class="card warn">
<p>An agent asked to run this operation with the <strong>organisation wallet</strong> on your behalf.
Approve only if you asked for it and the details below are what you expect.</p>
<form method="post" action="/confirm/${job.id}">
${csrfField(session.csrf)}
<input type="hidden" name="t" value="${token}">
<button class="primary" type="submit" name="decision" value="approve">Approve</button>
<button class="danger" type="submit" name="decision" value="reject">Reject</button>
</form></div>`
      : html`<p class="muted">This request is ${job.status}; there is nothing to confirm.</p>`

    sendPage(
      res,
      200,
      'Confirm an operation',
      html`<div class="card">${details}</div>
<h2>What will happen</h2>
<div class="card">${definitionList(summary)}</div>
${form}`,
      user
    )
  }

  @Post(':jobId')
  async decide(@Param('jobId') jobId: string, @Req() req: Request, @Res() res: Response): Promise<void> {
    const session = await requireSession(this.sessions, req, res)
    if (!session) return
    const user = session.principal.username
    if (!this.sessions.csrfValid(session, field(req, '_csrf'))) {
      sendMessage(res, 403, 'Not allowed', 'The form has expired. Reload the page and try again.', 'error', user)
      return
    }
    const decision = field(req, 'decision')
    if (decision !== 'approve' && decision !== 'reject') {
      sendMessage(res, 400, 'Invalid request', 'Choose Approve or Reject.', 'error', user)
      return
    }
    try {
      await this.jobs.decide(jobId, field(req, 't'), session.principal, decision === 'approve', randomUUID())
      sendMessage(
        res,
        200,
        decision === 'approve' ? 'Approved' : 'Rejected',
        decision === 'approve'
          ? 'The operation is queued and will run shortly. Your agent can follow it with get_job. You can close this page.'
          : 'The operation was rejected and will not run. You can close this page.',
        'ok',
        user
      )
    } catch (error) {
      this.logger.info({ jobId, err: (error as Error).message }, 'confirmation refused')
      sendMessage(res, 409, 'Not confirmed', guardOutput((error as Error).message, this.registry).value, 'error', user)
    }
  }
}

/** The human enters a secret and its allowed destinations. Only the requester may. */
@Controller('secrets')
export class SecretPageController {
  constructor(
    @Inject(GATEWAY_CONFIG) private readonly config: GatewayConfig,
    @Inject(SessionService) private readonly sessions: SessionService,
    @Inject(Peers) private readonly peers: Peers,
    @Inject(AUDIT) private readonly audit: AuditRecorder,
    @Inject(SECRET_REGISTRY) private readonly registry: SecretRegistry,
    @Inject(LOGGER) private readonly logger: Logger
  ) {}

  /** Checks the request behind the link and that the signed-in user owns it. */
  private async load(id: string, token: string, session: WebSession, res: Response) {
    const user = session.principal.username
    const request = await this.peers.secrets.describeRequest(id, token).catch(() => undefined)
    if (!request || request.ownerSub !== session.principal.sub) {
      sendMessage(res, 403, 'Not your request', 'This link belongs to another user, was already used, or does not exist.', 'error', user)
      return undefined
    }
    if (new Date(request.expiresAt).getTime() < Date.now()) {
      sendMessage(res, 410, 'Link expired', 'This request has expired. Ask your agent to request the secret again.', 'error', user)
      return undefined
    }
    return request
  }

  @Get(':id')
  async show(@Param('id') id: string, @Req() req: Request, @Res() res: Response): Promise<void> {
    const session = await requireSession(this.sessions, req, res)
    if (!session) return
    const token = query(req, 't')
    const request = await this.load(id, token, session, res)
    if (!request) return
    this.render(res, session, id, token, request)
  }

  private render(
    res: Response,
    session: WebSession,
    id: string,
    token: string,
    request: { purpose: string; expiresAt: string },
    error?: string
  ) {
    sendPage(
      res,
      error ? 400 : 200,
      'Enter a secret',
      html`${error ? html`<div class="card error"><p>${error}</p></div>` : ''}
<div class="card">${definitionList({ Purpose: request.purpose, 'Link expires at': request.expiresAt })}</div>
<div class="card warn"><p>Check that the address bar shows <strong>${new URL(this.config.PUBLIC_URL).host}</strong>.
The value is stored in the organisation's vault. Your agent only receives a reference to it, never the value,
and the gateway only sends it to the destinations you allow below.</p></div>
<form method="post" action="/secrets/${id}" autocomplete="off">
${csrfField(session.csrf)}
<input type="hidden" name="t" value="${token}">
<label for="value">Secret value</label>
<input type="password" id="value" name="value" required maxlength="8192" autocomplete="new-password">
<label for="origins">Allowed destination origins (one per line, for example https://files.example.com)</label>
<textarea id="origins" name="origins" required></textarea>
<button class="primary" type="submit">Store secret</button>
</form>`,
      session.principal.username
    )
  }

  @Post(':id')
  async submit(@Param('id') id: string, @Req() req: Request, @Res() res: Response): Promise<void> {
    const session = await requireSession(this.sessions, req, res)
    if (!session) return
    const user = session.principal.username
    if (!this.sessions.csrfValid(session, field(req, '_csrf'))) {
      sendMessage(res, 403, 'Not allowed', 'The form has expired. Reload the page and try again.', 'error', user)
      return
    }
    const token = field(req, 't')
    const value = field(req, 'value')
    // Registered before anything else touches it, so no later output can carry it.
    this.registry.register(value)
    const request = await this.load(id, token, session, res)
    if (!request) return

    const origins = parseOrigins(field(req, 'origins'), this.config.ALLOW_INSECURE_HTTP)
    if (!value || value.length > 8192) return this.render(res, session, id, token, request, 'Enter the secret value.')
    if ('error' in origins) return this.render(res, session, id, token, request, origins.error)

    const requestId = randomUUID()
    try {
      await this.peers.secrets.complete(id, token, session.principal, value, origins.list)
      await this.audit.record({
        action: 'page.secret_set',
        outcome: 'succeeded',
        principal: session.principal,
        args: { id, allowedOrigins: origins.list },
        requestId
      })
      sendMessage(res, 200, 'Secret stored', 'The secret is stored. Return to your agent; it can now use the reference it received.', 'ok', user)
    } catch (error) {
      const message = guardOutput((error as Error).message, this.registry).value
      this.logger.warn({ requestId, err: message }, 'storing a secret failed')
      await this.audit
        .record({ action: 'page.secret_set', outcome: 'failed', principal: session.principal, args: { id }, detail: message, requestId })
        .catch(() => undefined)
      sendMessage(res, 400, 'Not stored', message, 'error', user)
    }
  }
}

/** Parses the allowed origins the human typed: https URLs reduced to their origin. */
export function parseOrigins(input: string, allowHttp: boolean): { list: string[] } | { error: string } {
  const entries = input
    .split(/[\s,]+/)
    .map((entry) => entry.trim())
    .filter(Boolean)
  if (entries.length === 0) return { error: 'Enter at least one allowed origin.' }
  if (entries.length > 10) return { error: 'Enter at most 10 origins.' }
  const list = new Set<string>()
  for (const entry of entries) {
    let url: URL
    try {
      url = new URL(entry)
    } catch {
      return { error: `"${entry}" is not a URL.` }
    }
    if (url.protocol !== 'https:' && !(allowHttp && url.protocol === 'http:'))
      return { error: `"${entry}" must start with https://.` }
    if (url.username || url.password) return { error: `"${entry}" must not contain credentials.` }
    list.add(url.origin)
  }
  return { list: [...list] }
}

/** Admins import the organisation's Gaia-X credentials into walt.id. */
@Controller('admin')
export class AdminPageController {
  constructor(
    @Inject(SessionService) private readonly sessions: SessionService,
    @Inject(Peers) private readonly peers: Peers,
    @Inject(AUDIT) private readonly audit: AuditRecorder,
    @Inject(SECRET_REGISTRY) private readonly registry: SecretRegistry,
    @Inject(LOGGER) private readonly logger: Logger
  ) {}

  @Get('credentials')
  async show(@Req() req: Request, @Res() res: Response): Promise<void> {
    const session = await requireSession(this.sessions, req, res, 'ocean:admin')
    if (!session) return
    await this.render(res, session)
  }

  private async render(res: Response, session: WebSession, notice?: { kind: 'ok' | 'error'; text: string }) {
    let list
    try {
      const credentials = guardOutput(await this.peers.waltid.listCredentials(), this.registry).value
      list = credentials.length
        ? html`<table><tr><th>Id</th><th>Types</th><th>Issuer</th><th>Valid</th></tr>${credentials.map(
            (credential) =>
              html`<tr><td>${credential.id}</td><td>${credential.types.join(', ')}</td><td>${credential.issuer ?? ''}</td><td>${
                credential.validFrom ?? '?'
              } – ${credential.validUntil ?? '?'}</td></tr>`
          )}</table>`
        : html`<p class="muted">No credentials yet.</p>`
    } catch (error) {
      list = html`<p class="muted">The wallet cannot be reached: ${guardOutput((error as Error).message, this.registry).value}</p>`
    }
    sendPage(
      res,
      notice?.kind === 'error' ? 400 : 200,
      'Organisation credentials',
      html`${notice ? html`<div class="card ${notice.kind}"><p>${notice.text}</p></div>` : ''}
<div class="card">${list}</div>
<h2>Import a credential</h2>
<form method="post" action="/admin/credentials" autocomplete="off">
${csrfField(session.csrf)}
<label for="jwt">Verifiable credential (signed JWT, as issued by the GXDCH)</label>
<textarea id="jwt" name="jwt" required maxlength="65536"></textarea>
<label for="did">DID the credential belongs to</label>
<input type="text" id="did" name="did" required maxlength="512" placeholder="did:web:example.com">
<button class="primary" type="submit">Import</button>
</form>`,
      session.principal.username
    )
  }

  @Post('credentials')
  async import(@Req() req: Request, @Res() res: Response): Promise<void> {
    const session = await requireSession(this.sessions, req, res, 'ocean:admin')
    if (!session) return
    if (!this.sessions.csrfValid(session, field(req, '_csrf'))) {
      sendMessage(res, 403, 'Not allowed', 'The form has expired. Reload the page and try again.', 'error', session.principal.username)
      return
    }
    const jwt = field(req, 'jwt').trim()
    const did = field(req, 'did').trim()
    this.registry.register(jwt)
    if (!/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/.test(jwt))
      return this.render(res, session, { kind: 'error', text: 'The credential must be a compact JWT (three dot-separated parts).' })
    if (!/^did:[a-z0-9]+:[A-Za-z0-9._:%-]+$/.test(did))
      return this.render(res, session, { kind: 'error', text: 'Enter a valid DID, for example did:web:example.com.' })

    const requestId = randomUUID()
    const admin: Principal = session.principal
    try {
      const summary = await this.peers.waltid.importCredential(jwt, did, admin)
      await this.audit.record({
        action: 'page.credential_import',
        outcome: 'succeeded',
        principal: admin,
        args: { did, types: summary.types, issuer: summary.issuer },
        credentialIds: [summary.id],
        requestId
      })
      await this.render(res, session, { kind: 'ok', text: `Imported credential ${summary.id} (${summary.types.join(', ')}).` })
    } catch (error) {
      const message = guardOutput((error as Error).message, this.registry).value
      this.logger.warn({ requestId, err: message }, 'credential import failed')
      await this.audit
        .record({ action: 'page.credential_import', outcome: 'failed', principal: admin, args: { did }, detail: message, requestId })
        .catch(() => undefined)
      await this.render(res, session, { kind: 'error', text: `Import failed: ${message}` })
    }
  }
}
