/**
 * Contracts between the gateway's modules. Every module codes against these interfaces and
 * injection tokens, never against another module's classes, so the modules can be built
 * and tested independently.
 *
 * Module ownership:
 *   core/          CoreModule (@Global): config, databases, audit, tool registry, jobs,
 *                  worker, executor registry, web pages, auth
 *   secrets/       SecretsModule: SECRET_STORE
 *   signer/        SignerClientModule (@Global): WALLET_SIGNER
 *   ocean/         OceanModule: NAUTILUS, Ocean tools and job executors
 *   integrations/  NextcloudModule (NEXTCLOUD), WaltIdModule (WALTID), GaiaXModule (GAIAX)
 */
import type { CredentialProvider, Nautilus } from '@deltadao/nautilus'
import type { z } from 'zod'
import type { GatewayConfig } from '../../libs/config/index.js'
import type { DbHandle } from '../../libs/db/index.js'
import type { Principal } from '../../libs/oidc/index.js'
import type { SecretRegistry } from '../../libs/secrets/index.js'

// Injection tokens ------------------------------------------------------------------------

export const GATEWAY_CONFIG = Symbol('GATEWAY_CONFIG') // GatewayConfig
export const APP_DB = Symbol('APP_DB') // DbHandle, role nautilus_app
export const AUDIT_WRITER_DB = Symbol('AUDIT_WRITER_DB') // DbHandle, role audit_writer
export const AUDIT_READER_DB = Symbol('AUDIT_READER_DB') // DbHandle | undefined, role audit_reader
export const SECRET_REGISTRY = Symbol('SECRET_REGISTRY') // SecretRegistry (output guard values)
export const AUDIT = Symbol('AUDIT') // AuditRecorder
export const TOOLS = Symbol('TOOLS') // ToolRegistry
export const JOBS = Symbol('JOBS') // JobService
export const EXECUTORS = Symbol('EXECUTORS') // JobExecutorRegistry
export const SECRET_STORE = Symbol('SECRET_STORE') // SecretStore
export const NAUTILUS = Symbol('NAUTILUS') // NautilusProvider
export const NEXTCLOUD = Symbol('NEXTCLOUD') // NextcloudService
export const WALTID = Symbol('WALTID') // WaltIdService
export const GAIAX = Symbol('GAIAX') // GaiaXService
export const LOGGER = Symbol('LOGGER') // pino Logger
export const WALLET_SIGNER = Symbol('WALLET_SIGNER') // SignerClient: ethers Signer backed by the signer service

export type { DbHandle, GatewayConfig, Principal, SecretRegistry }

// Roles -----------------------------------------------------------------------------------

export const ROLES = ['ocean:read', 'ocean:publish', 'ocean:consume', 'ocean:admin'] as const
export type Role = (typeof ROLES)[number]

// Audit -----------------------------------------------------------------------------------

export interface AuditFields {
  action: string
  outcome: 'allowed' | 'denied' | 'succeeded' | 'failed' | 'requested' | 'confirmed' | 'rejected' | 'redacted'
  principal?: Pick<Principal, 'sub' | 'username' | 'clientId'>
  /** Already-redacted arguments. The recorder runs the output guard on them again. */
  args?: Record<string, unknown>
  jobId?: string
  opId?: string
  did?: string
  txHashes?: string[]
  credentialIds?: string[]
  verifier?: string
  detail?: string
  requestId?: string
}

export interface AuditRecorder {
  /** Appends one hash-chained event. Never throws away an event silently. */
  record(event: AuditFields): Promise<void>
}

// Tools -----------------------------------------------------------------------------------

export interface ToolAnnotationsHint {
  readOnlyHint?: boolean
  destructiveHint?: boolean
  idempotentHint?: boolean
  openWorldHint?: boolean
}

export interface ToolContext {
  principal: Principal
  requestId: string
}

export type ToolOutcome =
  | {
      kind: 'result'
      /** Structured result. Passed through the output guard before it reaches the agent. */
      data: Record<string, unknown>
      /** Extra fields for this call's audit event. */
      audit?: Partial<Pick<AuditFields, 'jobId' | 'did' | 'txHashes' | 'detail'>>
    }
  | {
      /**
       * The human must act in the browser (confirm a job, enter a secret). The registry
       * turns this into an MCP URL-mode elicitation; `data` is returned alongside so a
       * client without elicitation support still gets the URL and the job id.
       */
      kind: 'url-elicitation'
      url: string
      message: string
      elicitationId: string
      data: Record<string, unknown>
      audit?: Partial<Pick<AuditFields, 'jobId' | 'did' | 'detail'>>
    }

export interface ToolDefinition<I = unknown> {
  name: string
  title: string
  description: string
  /** Keycloak client role required to call the tool. */
  role: Role
  annotations: ToolAnnotationsHint
  /** Zod schema of the input. The registry also rejects inputs that carry a secret value. */
  input: z.ZodType<I>
  handler(input: I, ctx: ToolContext): Promise<ToolOutcome>
}

export interface ToolRegistry {
  register<I>(tool: ToolDefinition<I>): void
}

// Jobs ------------------------------------------------------------------------------------

export const JOB_KINDS = [
  'publish_asset',
  'edit_asset',
  'set_price',
  'revoke_asset',
  'access_asset',
  'start_compute',
  'get_compute_result'
] as const
export type JobKind = (typeof JOB_KINDS)[number]

export interface CreateJobRequest {
  kind: JobKind
  principal: Principal
  requestId: string
  /** Validated tool input; may contain secret references, never secret values. */
  input: Record<string, unknown>
  /** What the human sees on the confirmation page. Must not contain secrets. */
  summary: Record<string, unknown>
  /**
   * Estimated spend in the payment token's smallest unit ('0' for free operations): every
   * component the job may pay (price, publish-market fee, provider fees, escrow). The human
   * confirms it, and the worker refuses to pay more.
   */
  spendEstimate: string
  /** Purchases: `${did}:${serviceId}:${sub}` so a repeated call joins the active job. */
  idempotencyKey?: string
}

export interface CreatedJob {
  jobId: string
  /** Single-use confirmation URL (contains a random token; only the requester can use it). */
  confirmUrl: string
  /** True when an active job with the same idempotency key already existed. */
  existing: boolean
}

export interface JobView {
  jobId: string
  kind: JobKind
  status: string
  summary: Record<string, unknown>
  result?: Record<string, unknown>
  error?: string
  createdAt: string
  finishedAt?: string
}

export interface JobService {
  /** Checks quotas and spend caps, then stores the job as awaiting_confirmation. */
  create(request: CreateJobRequest): Promise<CreatedJob>
  /** A job of `principal` (admins may read any). */
  get(jobId: string, principal: Principal): Promise<JobView | undefined>
}

export interface JobRecord {
  id: string
  kind: JobKind
  wallet: string
  input: Record<string, unknown>
  summary: Record<string, unknown>
  requestedBySub: string
  requestedByUsername: string
  clientId: string
  spendEstimate: string
}

export interface WorkerContext {
  requestId: string
  /** The human the job runs for, for audit and the signer's X-On-Behalf-Of. */
  onBehalfOf: { sub: string; username: string }
  /**
   * Call right before each payment with the job's actual cumulative total so far (everything
   * paid or about to be paid, in the payment token's smallest unit). Throws when it exceeds
   * the confirmed `spendEstimate` or a spend cap; otherwise records it as spent.
   */
  checkSpend(actualAmount: string): Promise<void>
  /** Aborted when the job passes its deadline. Pass it to every network call that can stall. */
  signal: AbortSignal
}

export interface JobOutcome {
  /** Passed through the output guard before it is stored. */
  result: Record<string, unknown>
  did?: string
  opId?: string
  txHashes?: string[]
  credentialIds?: string[]
  verifier?: string
}

export interface JobExecutor {
  kind: JobKind
  execute(job: JobRecord, ctx: WorkerContext): Promise<JobOutcome>
}

export interface JobExecutorRegistry {
  register(executor: JobExecutor): void
}

// Secrets ---------------------------------------------------------------------------------

export interface SecretMetadata {
  ref: string
  purpose: string
  status: 'pending' | 'set' | 'revoked'
  allowedOrigins: string[]
  createdAt: string
  setAt?: string
}

export interface SecretRequest {
  ref: string
  id: string
  /** URL of the secret page with a single-use token, valid 10 minutes. */
  url: string
  expiresAt: string
}

export interface SecretStore {
  /** Starts a request; the value is entered by `owner` on the secret page. */
  createRequest(owner: Principal, purpose: string): Promise<SecretRequest>
  /** Called by the secret page after it verified that the logged-in user is the owner. */
  complete(id: string, token: string, owner: Principal, value: string, allowedOrigins: string[]): Promise<void>
  /** Metadata of the request behind `token`, for rendering the page (no value). */
  describeRequest(id: string, token: string): Promise<{ purpose: string; ownerSub: string; expiresAt: string } | undefined>
  list(owner: Principal): Promise<SecretMetadata[]>
  revoke(ref: string, owner: Principal): Promise<void>
  /**
   * Returns the value for use in the worker only. Refuses unless `ownerSub` owns the
   * secret and `destinationUrl`'s origin is one of its allowed origins. Registers the
   * value with the output guard.
   */
  resolve(ref: string, use: { ownerSub: string; destinationUrl: string }): Promise<string>
  /** Gateway-owned secrets (share passwords): store and read back by id. */
  putSystemSecret(purpose: string, value: string): Promise<string>
  getSystemSecret(id: string): Promise<string>
  destroySystemSecret(id: string): Promise<void>
}

// Ocean -----------------------------------------------------------------------------------

export interface SignerCallContext {
  signal?: AbortSignal
  requestId: string
  onBehalfOf: { sub: string; username: string }
}

/** The ethers Signer for the organisation wallet, backed by the separate signer service. */
export interface WalletSigner {
  /** Sets who the next signer calls act for (X-Request-Id / X-On-Behalf-Of); jobs run one at a time per wallet. */
  setCallContext(context: SignerCallContext | undefined): void
  /** The context of the current async flow, so other modules can attribute their audit events. */
  currentCallContext(): SignerCallContext | undefined
  health(): Promise<{ ok: boolean; detail: string }>
}

export interface NautilusProvider {
  /** The wallet's nautilus instance (signer = SignerClient, credentials = WaltIdService: wallet-api2 with the access key). */
  get(onBehalfOf?: { sub: string; username: string; requestId: string; signal?: AbortSignal }): Promise<Nautilus>
  walletAddress(): Promise<string>
}

// Nextcloud -------------------------------------------------------------------------------

export interface NextcloudEntry {
  /** Path relative to the publish folder (or inbox), never absolute or with `..`. */
  path: string
  name: string
  type: 'file' | 'folder'
  size?: number
  contentType?: string
  modified?: string
  fileId?: string
}

export interface NextcloudShare {
  shareId: string
  /** WebDAV URL of the public share (the password is not part of it). */
  url: string
  /** Basic-auth user for the share's WebDAV URL (the share token); the password is the share password. */
  authUser: string
  expiresAt: string
}

export interface NextcloudService {
  listPublishFolder(relativePath?: string): Promise<NextcloudEntry[]>
  statPublishFile(relativePath: string): Promise<NextcloudEntry>
  /** Streams the file and returns its sha256 (hex). */
  sha256(relativePath: string): Promise<string>
  /** Password-protected, read-only public share of one file in the publish folder. */
  createShare(relativePath: string, password: string, expiresAt: Date, label: string): Promise<NextcloudShare>
  deleteShare(shareId: string): Promise<void>
  /**
   * Writes into `<inbox>/<username>/`, never overwriting; returns the stored path. The upload
   * stops with an error after `NEXTCLOUD_UPLOAD_TIMEOUT_SECONDS` or when `signal` aborts.
   */
  deliverToInbox(
    username: string,
    fileName: string,
    body: ReadableStream<Uint8Array> | Uint8Array,
    options?: { signal?: AbortSignal }
  ): Promise<string>
  health(): Promise<{ ok: boolean; detail: string }>
}

// walt.id wallet-api2 / Gaia-X ---------------------------------------------------------------

/**
 * What the organisation's access key may do, as wallet-api2 reports it (`GET auth/account`).
 * Ids and flags only: the gateway never holds a credential document or a token here.
 */
export interface AccessKeyScope {
  keyId: string
  keyName: string
  organization: string
  /** The wallet the key acts from, and that wallet's address (the organisation wallet's). */
  walletId: string
  address: string
  scopes: string[]
  expiresAt: string
  /** Credentials the key may present. Their documents stay in the wallet. */
  credentialIds: string[]
  /** The wallet presents as the organisation's did:web. */
  presentAsOrg: boolean
  ddoSigning: boolean
  /** The key may answer requests without a consumer binding (today's Gaia-X `jwt_vc_json` sessions). */
  unboundRequests: boolean
}

/**
 * One credential the access key may present, as wallet-api2 lists it to an access token
 * (`GET wallet/{walletId}/credentials`): metadata only, never the credential, its subject or
 * its label. The values are what the wallet stored at import, not verified by anyone: they
 * reach the agent cut to one short line each (`untrustedText`); an issuer that is not a plain
 * DID or https URL reaches it as `unusual issuer omitted` (`displayIssuer`).
 */
export interface CredentialMetadata {
  id: string
  format: string
  issuer?: string
  /** `org` (the organisation's store) or `wallet` (the wallet's own). */
  store?: string
  addedAt?: string
}

/**
 * The credential list of the access key. `readable: false` when the key lacks the
 * "Read credential list" right (`read_credentials`); then only the ids of `keyScope()` are
 * known, and `reason` says why.
 */
export type CredentialListing = { readable: true; credentials: CredentialMetadata[] } | { readable: false; reason: string }

export interface WaltIdService {
  /**
   * Credential provider for nautilus: presents from wallet-api2 with the organisation's
   * access key, enforces TRUSTED_NODES and TRUSTED_VERIFIERS and audits every presentation.
   */
  credentialProvider(): CredentialProvider
  /** What the access key may do. */
  keyScope(): Promise<AccessKeyScope>
  /**
   * Issuer, format and store of the credentials in `scope` (from `keyScope()`), when the key
   * may read them. Only credentials still in that scope are listed, and a scope with other
   * credentials reads the list again, so the list never outlives the scope it was read for.
   */
  listCredentials(scope: Pick<AccessKeyScope, 'keyId' | 'credentialIds'>): Promise<CredentialListing>
  health(): Promise<{ ok: boolean; detail: string }>
}

/**
 * The result of one participant check. `pass` and `fail` decide the report's `ok`; `warn` is
 * a finding that does not (an informational check, for example one on unverified wallet
 * metadata); `info` is an informational result that is no finding and no evidence either,
 * never counted as `pass`; `skipped` means not checked, with the reason in `detail`.
 */
export type CheckStatus = 'pass' | 'fail' | 'warn' | 'info' | 'skipped'

export interface ParticipantCheck {
  name: string
  status: CheckStatus
  detail: string
}

export interface ParticipantReport {
  /** No check failed: every check that was run and decides readiness passed. */
  ok: boolean
  /** One line: counts per status, and the names of the failed, warned, info and skipped checks. */
  summary: string
  checks: ParticipantCheck[]
}

export interface GaiaXPresetInput {
  /** Addresses allowed to consume (required: the credential type alone is not a gate). */
  allowedAddresses: string[]
}

export interface GaiaXService {
  /** Applies the Gaia-X gate (types, trusted issuers, signature policy, allow list) to an AssetBuilder. */
  applyPreset(builder: unknown, input: GaiaXPresetInput): void
  /** Checks that the organisation's access key can present Gaia-X credentials. */
  verifyOwnParticipant(): Promise<ParticipantReport>
}
