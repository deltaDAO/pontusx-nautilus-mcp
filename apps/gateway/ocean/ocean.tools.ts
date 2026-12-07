import { createHash } from 'node:crypto'
import { isDeepStrictEqual } from 'node:util'
import { Inject, Injectable } from '@nestjs/common'
import {
  getCredentials,
  getDid,
  getLifecycleState,
  getMetadata,
  getOwner,
  getServiceCredentials,
  getServices,
  type Nautilus
} from '@deltadao/nautilus'
import { and, eq, isNull, sql } from 'drizzle-orm'
import { parseUnits } from 'ethers'
import { jobs, shares } from '../../../libs/db/index.js'
import { originAllowed, parseSecretRef } from '../../../libs/secrets/index.js'
import {
  APP_DB,
  type CreatedJob,
  type CreateJobRequest,
  type DbHandle,
  GATEWAY_CONFIG,
  type GatewayConfig,
  JOBS,
  type JobService,
  NAUTILUS,
  NEXTCLOUD,
  type NextcloudService,
  SECRET_STORE,
  type SecretStore,
  type ToolContext,
  type ToolDefinition,
  type ToolOutcome
} from '../contracts.js'
import type { NautilusService } from './nautilus.provider.js'
import { computeNodeBudget, orderTotal } from './fees.js'
import { cc0Details, cc0LegalCode, editedLicense } from './license-document.js'
import {
  assertTrustedEndpoint,
  checkRelativePath,
  concise,
  normaliseUrl,
  OceanToolError,
  assertFreeComputeServices,
  priceService,
  quoteAccessProviderFee,
  searchDocuments,
  type ServicePrice
} from './ocean-helpers.js'
import { publishExchange } from './publish-exchange.js'
import { paymentTokenRefusal } from './payment-token-check.js'
import {
  type AccessInput,
  accessInputSchema,
  type ComputeInput,
  computeInputSchema,
  type ComputeResultInput,
  computeResultInputSchema,
  computeStatusInputSchema,
  type EditInput,
  editInputSchema,
  getAssetInputSchema,
  listComputeEnvsInputSchema,
  type PublishInput,
  publishInputSchema,
  type RevokeInput,
  revokeInputSchema,
  type SearchInput,
  searchInputSchema,
  type SetPriceInput,
  setPriceInputSchema
} from './ocean.schemas.js'

/** One active job per caller, resolved pair of services and approved compute terms. */
export function computeJobKey(
  sub: string,
  input: ComputeInput,
  dataset: ServicePrice,
  algorithm: ServicePrice,
  nodeBudget: bigint
): string {
  const identity = [
    sub, input.datasetDid, dataset.serviceId, input.algorithmDid, algorithm.serviceId,
    input.free ?? false, input.computeEnv, input.maxJobDurationSeconds, input.maxNodeFees,
    dataset.amount.toString(), algorithm.amount.toString(), nodeBudget.toString()
  ]
  return `compute:${createHash('sha256').update(JSON.stringify(identity)).digest('hex')}`
}

/** Untrusted DDO text is cut, so a hostile description cannot flood the agent's context. */
const clip = (value: unknown, max = 2_000) =>
  typeof value === 'string' ? (value.length > max ? `${value.slice(0, max)}…` : value) : value

/** What the publish executor needs beyond the tool input; stored with the job. */
export interface PublishPrepared {
  resumeNft?: string
  nextcloudPath?: string
  expectedSha256?: string
  /** The file's size in bytes, declared in the DDO so consumers can cap the download. */
  expectedSize?: number
}

/** The address entries of a DDO credentials block's allow list. */
export function allowedAddressesOf(credentials: unknown): string[] {
  const allow = (credentials as { allow?: Array<{ type?: string; values?: unknown[] }> } | undefined)?.allow ?? []
  const out: string[] = []
  for (const entry of allow)
    if (entry.type === 'address')
      for (const value of entry.values ?? []) {
        const address = typeof value === 'string' ? value : (value as { address?: string })?.address
        if (address) out.push(address.toLowerCase())
      }
  return [...new Set(out)]
}

/** The Ocean tools: reads run directly, writes become jobs a human confirms. */
@Injectable()
export class OceanTools {
  constructor(
    @Inject(GATEWAY_CONFIG) private readonly config: GatewayConfig,
    @Inject(NAUTILUS) private readonly nautilus: NautilusService,
    @Inject(JOBS) private readonly jobs: JobService,
    @Inject(NEXTCLOUD) private readonly nextcloud: NextcloudService,
    @Inject(SECRET_STORE) private readonly secrets: SecretStore,
    @Inject(APP_DB) private readonly db: DbHandle
  ) {}

  private instance(ctx: ToolContext): Promise<Nautilus> {
    return this.nautilus.get({ sub: ctx.principal.sub, username: ctx.principal.username, requestId: ctx.requestId })
  }

  /** Refuses, before confirmation, a PAYMENT_TOKEN the fixed-rate exchange's fee collector does not allow. */
  private async assertPaymentTokenSellable(ctx: ToolContext, token: string, resumeNft?: string) {
    const nautilus = await this.instance(ctx)
    const { chainId } = nautilus.getOceanConfig()
    let refusal: string | undefined
    try {
      const exchange = await publishExchange(nautilus, resumeNft)
      refusal = await paymentTokenRefusal(nautilus.getSigner(), Number(chainId), exchange, token)
    } catch (error) {
      throw concise('checking PAYMENT_TOKEN on the fixed-rate exchange', error)
    }
    if (refusal) throw new OceanToolError(refusal)
  }

  private async assetOf(nautilus: Nautilus, did: string) {
    try {
      return await nautilus.getAsset(did)
    } catch (error) {
      throw concise(`resolving ${did}`, error)
    }
  }

  /** Edits, repricing and revocation only work on assets the organisation wallet owns. */
  private async assertOwned(asset: unknown) {
    const owner = getOwner(asset)
    const wallet = await this.nautilus.walletAddress()
    if (!owner || owner.toLowerCase() !== wallet.toLowerCase())
      throw new OceanToolError('the asset is not owned by the organisation wallet')
  }

  private async enqueue(
    ctx: ToolContext,
    request: Omit<CreateJobRequest, 'principal' | 'requestId'>,
    message: string
  ): Promise<ToolOutcome> {
    const created: CreatedJob = await this.jobs.create({ ...request, principal: ctx.principal, requestId: ctx.requestId })
    return {
      kind: 'url-elicitation',
      url: created.confirmUrl,
      message,
      elicitationId: created.jobId,
      data: {
        jobId: created.jobId,
        status: 'awaiting_confirmation',
        existing: created.existing,
        confirmUrl: created.confirmUrl,
        next: 'The user must confirm the job in the browser. Then poll get_job with the jobId.'
      },
      audit: { jobId: created.jobId }
    }
  }

  /** An amount of the payment token for the confirmation page ('0' when there is none). */
  private async display(amount: bigint): Promise<string> {
    if (amount === 0n && !this.config.PAYMENT_TOKEN) return '0'
    return this.nautilus.formatAmount(amount)
  }

  private async costOf(price: ServicePrice) {
    return {
      price: await this.display(price.price),
      publishMarketFee: await this.display(price.publishMarketFee),
      orderTotal: await this.display(price.amount)
    }
  }

  definitions(): ToolDefinition<any>[] {
    return [
      this.searchAssets(),
      this.getAsset(),
      this.listComputeEnvs(),
      this.getComputeStatus(),
      this.publishAsset(),
      this.editAsset(),
      this.setPrice(),
      this.revokeAsset(),
      this.accessAsset(),
      this.startCompute(),
      this.getComputeResult()
    ]
  }

  // Read tools --------------------------------------------------------------------------

  private searchAssets(): ToolDefinition<SearchInput> {
    return {
      name: 'search_assets',
      title: 'Search Ocean assets',
      description:
        'Full-text search of the Ocean node metadata index (name, description, tags, author). Returns DIDs and short metadata.',
      role: 'ocean:read',
      annotations: { readOnlyHint: true, openWorldHint: true },
      input: searchInputSchema,
      handler: async (input, ctx) => {
        const nautilus = await this.instance(ctx)
        const escaped = input.query.replace(/[+\-=&|><!(){}[\]^"~*?:\\/]/g, '\\$&')
        const filter: unknown[] = [{ term: { 'credentialSubject.chainId': this.config.CHAIN_ID } }]
        if (input.type) filter.push({ term: { 'credentialSubject.metadata.type': input.type } })
        let response: unknown
        try {
          response = await nautilus.query({
            query: {
              bool: {
                must: [
                  {
                    query_string: {
                      query: `${escaped}*`,
                      fields: [
                        'credentialSubject.metadata.name^3',
                        'credentialSubject.metadata.description',
                        'credentialSubject.metadata.tags^2',
                        'credentialSubject.metadata.author'
                      ],
                      default_operator: 'AND'
                    }
                  }
                ],
                filter
              }
            },
            size: input.size,
            from: input.from
          } as never)
        } catch (error) {
          throw concise('search', error)
        }
        const assets = searchDocuments(response).flatMap((document) => {
          try {
            const metadata = getMetadata(document)
            return [
              {
                did: getDid(document),
                name: metadata.name,
                type: metadata.type,
                author: metadata.author,
                tags: metadata.tags,
                description: clip(metadata.description, 300),
                services: getServices(document).map((service) => ({ id: service.id, type: service.type }))
              }
            ]
          } catch {
            return []
          }
        })
        return { kind: 'result', data: { count: assets.length, assets } }
      }
    }
  }

  private getAsset(): ToolDefinition<{ did: string }> {
    return {
      name: 'get_asset',
      title: 'Get an Ocean asset',
      description:
        'Metadata, services, prices and access rules of one asset. Files are node-encrypted and never shown.',
      role: 'ocean:read',
      annotations: { readOnlyHint: true, openWorldHint: true },
      input: getAssetInputSchema,
      handler: async (input, ctx) => {
        const nautilus = await this.instance(ctx)
        const asset = await this.assetOf(nautilus, input.did)
        const metadata = getMetadata(asset)
        const services = await Promise.all(
          getServices(asset).map(async (service) => {
            const price = await priceService(this.nautilus, nautilus, asset, service.id, undefined).then(
              (p) => ({ schema: p.schema, price: p.display }),
              (error: Error) => ({ schema: 'unknown', price: `unavailable: ${error.message.slice(0, 200)}` })
            )
            return {
              id: service.id,
              type: service.type,
              name: clip(service.name, 200),
              description: clip(service.description, 1_000),
              timeoutSeconds: service.timeout,
              node: service.serviceEndpoint,
              datatoken: service.datatokenAddress,
              ...price,
              credentials: getServiceCredentials(service)
            }
          })
        )
        return {
          kind: 'result',
          data: {
            did: getDid(asset),
            owner: getOwner(asset),
            lifecycleState: getLifecycleState(asset),
            metadata: {
              name: metadata.name,
              type: metadata.type,
              author: metadata.author,
              license: metadata.license,
              tags: metadata.tags,
              created: metadata.created,
              updated: metadata.updated,
              description: clip(metadata.description)
            },
            credentials: getCredentials(asset),
            allowedAddresses: allowedAddressesOf(getCredentials(asset)),
            services
          }
        }
      }
    }
  }

  private listComputeEnvs(): ToolDefinition<Record<string, never>> {
    return {
      name: 'list_compute_envs',
      title: 'List compute environments',
      description: "The configured Ocean node's Compute-to-Data environments, with resources, fees and queue state.",
      role: 'ocean:read',
      annotations: { readOnlyHint: true, openWorldHint: true },
      input: listComputeEnvsInputSchema,
      handler: async (_input, ctx) => {
        const nautilus = await this.instance(ctx)
        let envs
        try {
          envs = await nautilus.getComputeEnvironments()
        } catch (error) {
          throw concise('listing compute environments', error)
        }
        return {
          kind: 'result',
          data: {
            environments: envs.map((env) => ({
              id: env.id,
              description: clip(env.description, 500),
              consumerAddress: env.consumerAddress,
              resources: env.resources,
              fees: env.fees,
              free: env.free,
              minJobDuration: env.minJobDuration,
              maxJobDuration: env.maxJobDuration,
              runningJobs: env.runningJobs,
              queuedJobs: env.queuedJobs,
              maxJobs: env.maxJobs
            }))
          }
        }
      }
    }
  }

  private getComputeStatus(): ToolDefinition<{ jobId: string }> {
    return {
      name: 'get_compute_status',
      title: 'Get compute job status',
      description: 'Status and result list of a Compute-to-Data job started by the organisation wallet.',
      role: 'ocean:read',
      annotations: { readOnlyHint: true, openWorldHint: true },
      input: computeStatusInputSchema,
      handler: async (input, ctx) => {
        await this.assertComputeOwner(input.jobId, ctx)
        const nautilus = await this.instance(ctx)
        let job
        try {
          job = await nautilus.getComputeStatus({ jobId: input.jobId })
        } catch (error) {
          throw concise('reading the compute status', error)
        }
        if (!job) return { kind: 'result', data: { jobId: input.jobId, found: false } }
        return {
          kind: 'result',
          data: {
            jobId: input.jobId,
            found: true,
            status: job.status,
            statusText: clip(job.statusText, 300),
            finished: Boolean(job.dateFinished && Number(job.dateFinished) !== 0),
            dateCreated: job.dateCreated,
            dateFinished: job.dateFinished,
            datasets: job.inputDID,
            algorithm: job.algoDID,
            environment: job.environment,
            results: (job.results ?? []).map((result) => ({
              index: result.index,
              filename: result.filename,
              filesize: result.filesize,
              type: result.type
            }))
          }
        }
      }
    }
  }

  /**
   * Compute jobs all run under the shared organisation wallet, so the node cannot tell
   * users apart. Only the user who started the job (or an admin) may read its status or
   * copy its results, otherwise anyone with ocean:read could pull another user's results
   * into their own inbox.
   */
  private async assertComputeOwner(computeJobId: string, ctx: ToolContext): Promise<void> {
    if (ctx.principal.roles.includes('ocean:admin')) return
    const [owner] = await this.db.db
      .select({ sub: jobs.requestedBySub })
      .from(jobs)
      .where(and(eq(jobs.kind, 'start_compute'), eq(jobs.status, 'succeeded'), sql`${jobs.result}->>'jobId' = ${computeJobId}`))
      .limit(1)
    if (!owner || owner.sub !== ctx.principal.sub)
      throw new OceanToolError('no compute job with this id was started by you')
  }

  // Write tools -------------------------------------------------------------------------

  private assertTrustedNode() {
    const node = normaliseUrl(this.config.OCEAN_NODE_URL)
    if (!this.config.TRUSTED_NODES.some((trusted) => normaliseUrl(trusted) === node))
      throw new OceanToolError('OCEAN_NODE_URL is not in TRUSTED_NODES: publishing is disabled')
  }

  private publishAsset(): ToolDefinition<PublishInput> {
    return {
      name: 'publish_asset',
      title: 'Publish an Ocean asset',
      description:
        'Publishes a dataset from the Nextcloud publish folder ({nextcloudPath}) or a URL ({url, headers: {Name: {secretRef}}}) as an Ocean asset with an access or compute service on the configured network (default OP Sepolia). Pricing is free, or a fixed price in the payment token (default devEURAU; see whoami). Only the listed addresses may consume it. With license set to the CC0 legal code URL, licenseName sets the display name and the legal code is attached as a license document with its pinned digest. A human confirms the file, hash, price, terms, tags, node and allow list in the browser before anything is signed.',
      role: 'ocean:publish',
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
      input: publishInputSchema,
      handler: async (input, ctx) => {
        this.assertTrustedNode()
        if (input.licenseName && input.license !== cc0LegalCode)
          throw new OceanToolError('licenseName requires the supported CC0 license document URL')
        if (input.allowedAddresses.some(address => address === '*') && !input.verifiedAccess)
          throw new OceanToolError('all ETH addresses requires Gaia-X Participant verification')
        if (input.gaiaX && input.verifiedAccess)
          throw new OceanToolError('select one Gaia-X access policy')
        if (input.trustedAlgorithmDids && (input.serviceType !== 'compute' || input.algorithm))
          throw new OceanToolError('trustedAlgorithmDids requires a compute dataset')
        const prepared: PublishPrepared = {}
        if (input.resumeFromJobId) {
          const [original] = await this.db.db.select().from(jobs).where(and(
            eq(jobs.id, input.resumeFromJobId), eq(jobs.requestedBySub, ctx.principal.sub),
            eq(jobs.status, 'failed'), eq(jobs.kind, 'publish_asset')
          )).limit(1)
          const match = /^publish incomplete: NFT (0x[0-9a-fA-F]{40}) was created \(datatokens: (?:0x[0-9a-fA-F]{40}|none)\)\./.exec(original?.error ?? '')
          if (!match || !original?.confirmedAt || !('url' in input.file))
            throw new OceanToolError('recovery requires your confirmed, incomplete URL publication with no pending metadata transaction')
          // A failed recovery saved its own resumeFromJobId; compare only the publication inputs.
          const { prepared: _prepared, resumeFromJobId: _previousSource, ...previous } = original.input
          const { resumeFromJobId: _source, ...requested } = input
          if (!isDeepStrictEqual(previous, requested) || original.wallet.toLowerCase() !== (await this.nautilus.walletAddress()).toLowerCase())
            throw new OceanToolError('recovery requires the same publisher and publication inputs')
          prepared.resumeNft = match[1]
        }
        let file: Record<string, unknown>

        if ('nextcloudPath' in input.file) {
          const path = checkRelativePath(input.file.nextcloudPath)
          const entry = await this.nextcloud.statPublishFile(path)
          if (entry.type !== 'file') throw new OceanToolError(`${path} is not a file`)
          const sha256 = await this.nextcloud.sha256(path)
          prepared.nextcloudPath = path
          prepared.expectedSha256 = sha256
          if (typeof entry.size === 'number' && Number.isSafeInteger(entry.size)) prepared.expectedSize = entry.size
          file = { source: 'nextcloud', path, size: entry.size, contentType: entry.contentType, sha256 }
        } else {
          const url = new URL(input.file.url)
          const insecureOk = this.config.ALLOW_INSECURE_HTTP && url.protocol === 'http:'
          if (url.protocol !== 'https:' && !insecureOk) throw new OceanToolError('the file URL must be https://')
          if (url.username || url.password) throw new OceanToolError('the file URL must not contain credentials')
          const headers = input.file.headers ?? {}
          await this.checkHeaderRefs(ctx, url.toString(), headers)
          file = {
            source: 'url',
            url: url.toString(),
            headers: Object.fromEntries(Object.entries(headers).map(([name, { secretRef }]) => [name, secretRef])),
            sha256: 'not computed (URL file)'
          }
        }

        let price = 'free'
        if (input.pricing.type === 'fixed') {
          const token = await this.nautilus.paymentToken()
          if (Number(input.pricing.price) <= 0) throw new OceanToolError('a fixed price must be more than 0')
          await this.assertPaymentTokenSellable(ctx, token.address, prepared.resumeNft)
          price = `${input.pricing.price} ${token.symbol} (${token.address}) per datatoken; buyers also pay the exchange's protocol fee`
        }

        const summary = {
          action: prepared.resumeNft ? 'Complete metadata on the existing Ocean NFT' : 'Publish a new Ocean asset',
          ...(prepared.resumeNft && { nftAddress: prepared.resumeNft, originalJob: input.resumeFromJobId }),
          name: input.name,
          author: input.author,
          description: input.description,
          tags: input.tags,
          license: input.license,
          ...(input.licenseName && { licenseName: input.licenseName }),
          ...(input.license === cc0LegalCode && {
            licenseDocument: { url: cc0LegalCode, ...cc0Details, digest: 'CC0 legal code digest pinned by the gateway' }
          }),
          serviceType: input.serviceType,
          file,
          price,
          node: this.config.OCEAN_NODE_URL,
          allowedAddresses: input.allowedAddresses,
          gaiaX: Boolean(input.gaiaX || input.verifiedAccess),
          ...(input.verifiedAccess && { verifiedAccess: input.verifiedAccess }),
          ...(input.copyrightHolder && { copyrightHolder: input.copyrightHolder }),
          ...(input.participantCredentialUrl && { participantCredentialUrl: input.participantCredentialUrl }),
          orderValiditySeconds: input.timeoutSeconds,
          ...(input.algorithm && { assetType: 'algorithm', algorithm: input.algorithm }),
          ...(input.trustedAlgorithmDids && { trustedAlgorithmDids: input.trustedAlgorithmDids }),
          publisher: await this.nautilus.walletAddress()
        }
        return this.enqueue(
          ctx,
          {
            kind: 'publish_asset',
            input: { ...input, prepared } as unknown as Record<string, unknown>,
            summary,
            spendEstimate: '0'
          },
          `Confirm publishing "${input.name}" to ${this.config.OCEAN_NODE_URL}`
        )
      }
    }
  }

  /** Every header ref must be the caller's, set, and allowed for the file URL's origin. */
  private async checkHeaderRefs(ctx: ToolContext, url: string, headers: Record<string, { secretRef: string }>) {
    const refs = Object.values(headers).map((header) => header.secretRef)
    if (refs.length === 0) return
    const mine = new Map((await this.secrets.list(ctx.principal)).map((meta) => [meta.ref, meta]))
    for (const ref of refs) {
      const { backend } = parseSecretRef(ref)
      if (backend === 'env') {
        if (this.config.SECRETS_BACKEND !== 'env') throw new OceanToolError(`${ref}: environment secrets are disabled`)
        continue
      }
      const meta = mine.get(ref)
      if (!meta) throw new OceanToolError(`${ref} is unknown`)
      if (meta.status !== 'set') throw new OceanToolError(`${ref} is ${meta.status}`)
      if (!originAllowed(url, meta.allowedOrigins))
        throw new OceanToolError(`${ref} may not be sent to ${new URL(url).origin}; its allowed origins are ${meta.allowedOrigins.join(', ')}`)
    }
  }

  private editAsset(): ToolDefinition<EditInput> {
    return {
      name: 'edit_asset',
      title: 'Edit an Ocean asset',
      description:
        "Changes an asset's name, description, author, copyright holder, provider credential URL, license, license document, Gaia-X participant access, access duration, tags or address allow list. license renames the license and keeps its documents. licenseDocumentUrl adds or updates a remote license document; give its SHA-256 and file type in licenseDocumentDetails unless it is the pinned CC0 legal code. The gateway does not fetch the document, so the approval page marks supplied digests as unverified. The allow list cannot become empty. Needs confirmation.",
      role: 'ocean:publish',
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: true },
      input: editInputSchema,
      handler: async (input, ctx) => {
        const { did, ...changes } = input
        if (Object.values(changes).every((value) => value === undefined || (Array.isArray(value) && value.length === 0)))
          throw new OceanToolError('nothing to change')
        const nautilus = await this.instance(ctx)
        const asset = await this.assetOf(nautilus, did)
        await this.assertOwned(asset)
        const current = allowedAddressesOf(getCredentials(asset))
        const removed = new Set((input.removeAllowedAddresses ?? []).map((a) => a.toLowerCase()))
        const resulting = [...new Set([...current, ...(input.addAllowedAddresses ?? []).map((a) => a.toLowerCase())])].filter(
          (address) => !removed.has(address)
        )
        if (input.allowAllEthAddresses && (input.verifiedAccess !== 'Gaia-X Participant' || input.addAllowedAddresses || input.removeAllowedAddresses))
          throw new OceanToolError('select Gaia-X Participant with all ETH addresses and omit individual address changes')
        if (input.licenseDocumentUrl && input.licenseDocumentUrl !== cc0LegalCode && !input.licenseDocumentDetails)
          throw new OceanToolError('supply the license document SHA-256 and file type')
        if (input.licenseDocumentDetails && !input.licenseDocumentUrl) throw new OceanToolError('supply the license document URL')
        if (input.accessDuration && !getServices(asset).some(s => s.id === input.accessDuration?.serviceId && s.type === 'access'))
          throw new OceanToolError('the duration must target an existing access service')
        if (!input.allowAllEthAddresses && resulting.length === 0) throw new OceanToolError('the allow list would become empty')
        const summary = {
          action: 'Edit an Ocean asset',
          did,
          name: getMetadata(asset).name,
          changes,
          // Show what gets written, e.g. that a rename keeps the attached license documents.
          ...((input.license || input.licenseDocumentUrl) && { licenseAfter: editedLicense(getMetadata(asset).license, input) }),
          ...(input.licenseDocumentUrl && {
            licenseDocumentDigest: input.licenseDocumentDetails
              ? 'SHA-256 and file type supplied by the caller, not verified by the gateway'
              : 'CC0 legal code digest pinned by the gateway'
          }),
          allowedAddressesAfter: input.allowAllEthAddresses ? ['*'] : resulting
        }
        return this.enqueue(
          ctx,
          { kind: 'edit_asset', input: input as unknown as Record<string, unknown>, summary, spendEstimate: '0' },
          `Confirm editing ${did}`
        )
      }
    }
  }

  private setPrice(): ToolDefinition<SetPriceInput> {
    return {
      name: 'set_price',
      title: 'Set a service price',
      description: 'Changes the fixed price of a service of an asset the organisation owns. Needs confirmation.',
      role: 'ocean:publish',
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: true },
      input: setPriceInputSchema,
      handler: async (input, ctx) => {
        const nautilus = await this.instance(ctx)
        const asset = await this.assetOf(nautilus, input.did)
        await this.assertOwned(asset)
        const current = await priceService(this.nautilus, nautilus, asset, input.serviceId, undefined)
        if (current.schema !== 'fixed') throw new OceanToolError('only a fixed-price service can be repriced')
        if (Number(input.price) <= 0) throw new OceanToolError('the price must be more than 0')
        const token = await this.nautilus.paymentToken()
        const summary = {
          action: 'Change a service price',
          did: input.did,
          name: getMetadata(asset).name,
          serviceId: input.serviceId,
          currentPrice: `${await this.display(current.price)} (rate plus the exchange's protocol fee)`,
          newPrice: `${input.price} ${token.symbol} per datatoken (buyers also pay the exchange's protocol fee)`
        }
        return this.enqueue(
          ctx,
          { kind: 'set_price', input: input as unknown as Record<string, unknown>, summary, spendEstimate: '0' },
          `Confirm the new price for ${input.did}`
        )
      }
    }
  }

  private revokeAsset(): ToolDefinition<RevokeInput> {
    return {
      name: 'revoke_asset',
      title: 'Revoke an Ocean asset',
      description:
        'Permanently revokes an asset (lifecycle state REVOKED_BY_PUBLISHER, one-way) and deletes its Nextcloud share links. Needs confirmation.',
      role: 'ocean:publish',
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: true },
      input: revokeInputSchema,
      handler: async (input, ctx) => {
        const nautilus = await this.instance(ctx)
        const asset = await this.assetOf(nautilus, input.did)
        await this.assertOwned(asset)
        const rows = await this.db.db
          .select({ path: shares.path })
          .from(shares)
          .where(and(eq(shares.did, input.did), isNull(shares.revokedAt)))
        const summary = {
          action: 'Revoke an Ocean asset (cannot be undone)',
          did: input.did,
          name: getMetadata(asset).name,
          nextcloudSharesDeleted: rows.map((row) => row.path)
        }
        return this.enqueue(
          ctx,
          { kind: 'revoke_asset', input: input as unknown as Record<string, unknown>, summary, spendEstimate: '0' },
          `Confirm revoking ${input.did}`
        )
      }
    }
  }

  private accessAsset(): ToolDefinition<AccessInput> {
    return {
      name: 'access_asset',
      title: 'Buy and download an asset',
      description:
        "Orders an access service (paying its price from the organisation wallet if needed) and delivers the file into the user's Nextcloud inbox. Returns the inbox path, never a download URL. Needs confirmation.",
      role: 'ocean:consume',
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
      input: accessInputSchema,
      handler: async (input, ctx) => {
        const nautilus = await this.instance(ctx)
        const asset = await this.assetOf(nautilus, input.did)
        const price = await priceService(this.nautilus, nautilus, asset, input.serviceId, 'access').catch((error) => {
          throw concise('pricing the service', error)
        })
        assertTrustedEndpoint(price.serviceEndpoint, this.config.TRUSTED_NODES, `service ${price.serviceId}`)
        const providerFee = await quoteAccessProviderFee(this.nautilus, nautilus, asset, price).catch((error) => {
          throw concise('quoting the provider fee', error)
        })
        const total = orderTotal({ price: price.price, publishMarketFee: price.publishMarketFee, providerFee })
        const totalDisplay = await this.display(total)
        const summary = {
          action: 'Buy and download an asset',
          did: input.did,
          name: getMetadata(asset).name,
          serviceId: price.serviceId,
          serviceName: price.serviceName,
          node: price.serviceEndpoint,
          cost: {
            price: await this.display(price.price),
            publishMarketFee: await this.display(price.publishMarketFee),
            providerFee: await this.display(providerFee),
            total: totalDisplay,
            note: 'The job is refused if the actual cost is higher when it runs.'
          },
          deliverTo: `${this.config.NEXTCLOUD_INBOX_FOLDER}/${ctx.principal.username}/`,
          payer: await this.nautilus.walletAddress()
        }
        return this.enqueue(
          ctx,
          {
            kind: 'access_asset',
            input: { did: input.did, serviceId: price.serviceId },
            summary,
            spendEstimate: total.toString(),
            idempotencyKey: `${input.did}:${price.serviceId}:${ctx.principal.sub}`
          },
          `Confirm buying "${getMetadata(asset).name}" for ${totalDisplay}`
        )
      }
    }
  }

  private startCompute(): ToolDefinition<ComputeInput> {
    return {
      name: 'start_compute',
      title: 'Start a compute job',
      description:
        'Starts a Compute-to-Data job of an algorithm on a dataset, paying both orders, the node’s provider fees and its escrow from the organisation wallet. The human confirms a ceiling for the node’s part (maxNodeFees, default: what is left of MAX_PER_ORDER after the orders). For a free environment and free services, pass free=true and computeEnv, omitting fee and duration options. Needs confirmation. Poll get_compute_status with the returned job id, then get_compute_result.',
      role: 'ocean:consume',
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
      input: computeInputSchema,
      handler: async (input, ctx) => {
        const nautilus = await this.instance(ctx)
        const dataset = await this.assetOf(nautilus, input.datasetDid)
        const algorithm = await this.assetOf(nautilus, input.algorithmDid)
        const [datasetPrice, algorithmPrice] = await Promise.all([
          priceService(this.nautilus, nautilus, dataset, input.datasetServiceId, 'compute'),
          priceService(this.nautilus, nautilus, algorithm, input.algorithmServiceId, undefined)
        ]).catch((error) => {
          throw concise('pricing the job', error)
        })
        assertTrustedEndpoint(datasetPrice.serviceEndpoint, this.config.TRUSTED_NODES, `dataset service ${datasetPrice.serviceId}`)
        assertTrustedEndpoint(
          algorithmPrice.serviceEndpoint,
          this.config.TRUSTED_NODES,
          `algorithm service ${algorithmPrice.serviceId}`
        )
        if (input.free) {
          if (!input.computeEnv || input.maxNodeFees !== undefined || input.maxJobDurationSeconds !== undefined)
            throw new OceanToolError('free compute requires computeEnv and uses the environment’s own fee and duration settings')
          assertFreeComputeServices(datasetPrice, algorithmPrice)
          const environments = await nautilus.getComputeEnvironments()
          if (!environments.some((env) => env.id === input.computeEnv && env.free))
            throw new OceanToolError('this environment does not advertise free compute')
        }
        const orders = datasetPrice.amount + algorithmPrice.amount
        // The node quotes its provider fees and the escrow only while the job is started, so
        // the human confirms a ceiling for them; the worker refuses anything above it.
        const token = this.config.PAYMENT_TOKEN ? await this.nautilus.paymentToken() : undefined
        const requested = input.maxNodeFees !== undefined && token ? parseUnits(input.maxNodeFees, token.decimals) : undefined
        const nodeBudget = !input.free && token ? computeNodeBudget(orders, await this.nautilus.maxPerOrder(), requested) : 0n
        const total = orders + nodeBudget
        const summary = {
          action: input.free ? 'Start a free compute job' : 'Start a compute job',
          dataset: {
            did: input.datasetDid,
            name: getMetadata(dataset).name,
            serviceId: datasetPrice.serviceId,
            ...(await this.costOf(datasetPrice))
          },
          algorithm: {
            did: input.algorithmDid,
            name: getMetadata(algorithm).name,
            serviceId: algorithmPrice.serviceId,
            ...(await this.costOf(algorithmPrice))
          },
          node: datasetPrice.serviceEndpoint,
          computeEnv: input.computeEnv ?? 'node default',
          maxJobDurationSeconds: input.maxJobDurationSeconds ?? 'environment default',
          cost: {
            orders: await this.display(orders),
            nodeFeesAndEscrowAtMost: await this.display(nodeBudget),
            ...(input.free ? {
              paymentTokenTotalAtMost: await this.display(total),
              networkGasEstimate: await this.nautilus.estimateFreeOrderGas(),
              note: 'Gas estimate at current rates for two input orders, allowing four transactions at 300,000 gas each. An on-chain reuse or atomic order takes one transaction per input. An existing order used as-is takes none. Actual network fees vary.'
            } : {
              totalAtMost: await this.display(total),
              note: "Provider fees and escrow are the node's quote when the job starts, in the payment token; the job is refused if they exceed this ceiling or the spend caps."
            })
          },
          deliverResultsTo: `${this.config.NEXTCLOUD_INBOX_FOLDER}/${ctx.principal.username}/ (with get_compute_result)`,
          payer: await this.nautilus.walletAddress()
        }
        return this.enqueue(
          ctx,
          {
            kind: 'start_compute',
            input: { ...input, ...(input.free && { orderFreeInputs: true, freeOrderGasQuoted: true }), datasetServiceId: datasetPrice.serviceId, algorithmServiceId: algorithmPrice.serviceId },
            summary,
            spendEstimate: total.toString(),
            idempotencyKey: computeJobKey(ctx.principal.sub, input, datasetPrice, algorithmPrice, nodeBudget)
          },
          `Confirm the compute job on "${getMetadata(dataset).name}"`
        )
      }
    }
  }

  private getComputeResult(): ToolDefinition<ComputeResultInput> {
    return {
      name: 'get_compute_result',
      title: 'Deliver a compute result',
      description:
        "Copies a finished compute job's result (by default outputs.tar) into the user's Nextcloud inbox. Returns the inbox path, never a download URL. Needs confirmation.",
      role: 'ocean:consume',
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
      input: computeResultInputSchema,
      handler: async (input, ctx) => {
        await this.assertComputeOwner(input.jobId, ctx)
        const nautilus = await this.instance(ctx)
        const job = await nautilus.getComputeStatus({ jobId: input.jobId }).catch((error) => {
          throw concise('reading the compute status', error)
        })
        if (!job) throw new OceanToolError('the node does not know this job')
        if (!job.dateFinished || Number(job.dateFinished) === 0) throw new OceanToolError('the job has not finished yet')
        const results = job.results ?? []
        const result =
          input.resultIndex !== undefined
            ? results.find((entry) => entry.index === input.resultIndex)
            : results.find((entry) => entry.type === 'output')
        if (!result) throw new OceanToolError('the job has no such result (see get_compute_status)')
        const summary = {
          action: 'Copy a compute result into Nextcloud',
          jobId: input.jobId,
          result: { index: result.index, filename: result.filename, filesize: result.filesize, type: result.type },
          deliverTo: `${this.config.NEXTCLOUD_INBOX_FOLDER}/${ctx.principal.username}/`
        }
        return this.enqueue(
          ctx,
          {
            kind: 'get_compute_result',
            input: { jobId: input.jobId, resultIndex: input.resultIndex, filename: result.filename, filesize: result.filesize },
            summary,
            spendEstimate: '0',
            idempotencyKey: `${input.jobId}:${result.index ?? 'output'}:${ctx.principal.sub}:result`
          },
          `Confirm copying ${result.filename} into your inbox`
        )
      }
    }
  }
}
