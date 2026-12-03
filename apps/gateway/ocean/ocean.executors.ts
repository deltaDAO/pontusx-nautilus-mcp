import { randomBytes } from 'node:crypto'
import { Inject, Injectable } from '@nestjs/common'
import {
  AssetBuilder,
  CredentialListTypes,
  FileObjectType,
  FileTypes,
  getDid,
  getCredentials,
  getServices,
  getMetadata,
  LifecycleStates,
  type Nautilus,
  type PricingConfigWithoutOwner,
  PublishIncompleteError,
  type PublishResponse,
  ServiceBuilder,
  ServiceTypes,
  type UrlFileObject
} from '@deltadao/nautilus'
import { and, eq, isNull } from 'drizzle-orm'
import { ZeroAddress } from 'ethers'
import type { Logger } from 'pino'
import { shares } from '../../../libs/db/index.js'
import {
  APP_DB,
  type DbHandle,
  GAIAX,
  type GaiaXService,
  GATEWAY_CONFIG,
  type GatewayConfig,
  type JobExecutor,
  type JobKind,
  type JobOutcome,
  type JobRecord,
  LOGGER,
  NAUTILUS,
  NEXTCLOUD,
  type NextcloudService,
  SECRET_REGISTRY,
  SECRET_STORE,
  type SecretRegistry,
  type SecretStore,
  type WorkerContext
} from '../contracts.js'
import {
  abortableStream,
  assertContentLength,
  DownloadError,
  downloadLimits,
  effectiveMaxBytes,
  fetchSameOrigin,
  limitBytes
} from './download.js'
import { inPaymentToken } from './fees.js'
import { cc0Details, cc0LegalCode, withLicenseDocument } from './license-document.js'
import type { NautilusService } from './nautilus.provider.js'
import {
  assertTrustedEndpoint,
  concise,
  dispositionFileName,
  OceanToolError,
  assertFreeComputeServices,
  priceService,
  safeFileName
} from './ocean-helpers.js'
import type { AccessInput, ComputeInput, EditInput, PublishInput, RevokeInput, SetPriceInput } from './ocean.schemas.js'
import { allowedAddressesOf, type PublishPrepared } from './ocean.tools.js'

const INDEXER_WAIT = { timeoutMs: 180_000 }
const DAY_MS = 24 * 60 * 60 * 1000

/** Transaction hashes of a publish or edit. */
function publishTxHashes(result: PublishResponse): string[] {
  const hashes = [result.setMetadataTxReceipt?.hash, ...result.services.map((service) => service.tx?.hash)]
  return [...new Set(hashes.filter((hash): hash is string => Boolean(hash)))]
}

/** The Ocean job executors, one per job kind. They run in the queue worker only. */
function applyParticipantPolicy(builder: AssetBuilder): void {
  builder.removeSsiPolicyV2().addSsiPolicyV2({
    version: '2', dcql: { credentials: [] }, vcPolicies: ['signature', 'expiration', 'not_before', 'revocation'],
    gaiax: { requireCompliance: true, minLabelLevel: 'SC' }
  }).setCredentialMatchRules({ match_allow: 'all' })
}

@Injectable()
export class OceanExecutors {
  constructor(
    @Inject(GATEWAY_CONFIG) private readonly config: GatewayConfig,
    @Inject(NAUTILUS) private readonly nautilus: NautilusService,
    @Inject(NEXTCLOUD) private readonly nextcloud: NextcloudService,
    @Inject(SECRET_STORE) private readonly secrets: SecretStore,
    @Inject(SECRET_REGISTRY) private readonly registry: SecretRegistry,
    @Inject(GAIAX) private readonly gaiax: GaiaXService,
    @Inject(APP_DB) private readonly db: DbHandle,
    @Inject(LOGGER) private readonly logger: Logger
  ) {}

  executors(): JobExecutor[] {
    const executor = (kind: JobKind, run: (job: JobRecord, ctx: WorkerContext) => Promise<JobOutcome>): JobExecutor => ({
      kind,
      execute: run
    })
    return [
      executor('publish_asset', (job, ctx) => this.publish(job, ctx)),
      executor('edit_asset', (job, ctx) => this.edit(job, ctx)),
      executor('set_price', (job, ctx) => this.setPrice(job, ctx)),
      executor('revoke_asset', (job, ctx) => this.revoke(job, ctx)),
      executor('access_asset', (job, ctx) => this.access(job, ctx)),
      executor('start_compute', (job, ctx) => this.compute(job, ctx)),
      executor('get_compute_result', (job, ctx) => this.computeResult(job, ctx))
    ]
  }

  /** The instance, with the signer's call context set for this job's async flow. */
  private instance(ctx: WorkerContext, signal?: AbortSignal): Promise<Nautilus> {
    return this.nautilus.get({ ...ctx.onBehalfOf, requestId: ctx.requestId, signal })
  }

  private async assetOf(nautilus: Nautilus, did: string) {
    try {
      return await nautilus.getAsset(did)
    } catch (error) {
      throw concise(`resolving ${did}`, error)
    }
  }

  // publish_asset -----------------------------------------------------------------------

  private async publish(job: JobRecord, ctx: WorkerContext): Promise<JobOutcome> {
    const input = job.input as unknown as PublishInput & { prepared: PublishPrepared }
    const nautilus = await this.instance(ctx)
    const wallet = await this.nautilus.walletAddress()

    await this.nautilus.preflightDdoSigning(wallet, ctx.signal)

    let file: UrlFileObject
    let share: { rowId: string; shareId: string; secretId: string } | undefined
    if ('nextcloudPath' in input.file) {
      const prepared = await this.shareNextcloudFile(job, input.prepared)
      file = prepared.file
      share = prepared.share
    } else {
      file = await this.urlFile(job, input.file)
    }

    try {
      const serviceBuilder = new ServiceBuilder<ServiceTypes, FileTypes.URL>({
        serviceType: input.serviceType === 'compute' ? ServiceTypes.COMPUTE : ServiceTypes.ACCESS,
        fileType: FileTypes.URL
      })
        .setServiceEndpoint(this.config.OCEAN_NODE_URL)
        .setName(input.serviceType === 'compute' ? 'Compute service' : 'Access service')
        .setTimeout(input.timeoutSeconds)
        .addFile(file)
        .setPricing(await this.pricing(nautilus, input))
      if (input.trustedAlgorithmDids) {
        serviceBuilder.allowRawAlgorithms(false).addTrustedAlgorithms(input.trustedAlgorithmDids.map(did => ({ did })))
      }
      const service = serviceBuilder.build()

      const builder = new AssetBuilder()
        .setType(input.algorithm ? 'algorithm' : 'dataset')
        .setName(input.name)
        .setDescription(input.description)
        .setAuthor(input.author)
        .setProvidedBy(input.author)
        .setLicense(input.license === cc0LegalCode ? withLicenseDocument(input.licenseName ?? input.license, cc0LegalCode, cc0Details) : input.license)
        .addService(service)
        .setOwner(wallet)
        .addCredentialAddresses(CredentialListTypes.ALLOW, input.allowedAddresses)
      if (input.copyrightHolder) builder.setCopyrightHolder(input.copyrightHolder)
      if (input.participantCredentialUrl) builder.setProvidedBy(input.participantCredentialUrl)
      if (input.verifiedAccess) applyParticipantPolicy(builder)
      if (input.algorithm) builder.setAlgorithm(input.algorithm)
      if (input.tags.length) builder.addTags(input.tags)
      if (input.prepared.expectedSha256)
        builder.addAdditionalInformation({
          'nautilus-mcp:sha256': input.prepared.expectedSha256,
          ...(input.prepared.expectedSize !== undefined ? { 'nautilus-mcp:size': input.prepared.expectedSize } : {})
        })
      if (input.gaiaX) this.gaiax.applyPreset(builder, { allowedAddresses: input.allowedAddresses })

      let result: PublishResponse
      try {
        const asset = builder.build()
        result = input.prepared.resumeNft
          ? await nautilus.completePublish(input.prepared.resumeNft, asset, { waitForIndexer: INDEXER_WAIT })
          : await nautilus.publish(asset, { waitForIndexer: INDEXER_WAIT })
      } catch (error) {
        // Mined but not indexed (yet): the asset exists.
        const published = (error as { published?: PublishResponse }).published
        if (!published) throw error
        result = published
      }

      const did = getDid(result.ddo)
      if (share) await this.db.db.update(shares).set({ did }).where(eq(shares.id, share.rowId))
      const txHashes = publishTxHashes(result)
      return {
        did,
        txHashes,
        result: {
          did,
          nftAddress: result.nftAddress,
          indexed: result.indexed ?? false,
          txHashes,
          nextcloudPath: input.prepared.nextcloudPath,
          sha256: input.prepared.expectedSha256
        }
      }
    } catch (error) {
      if (error instanceof PublishIncompleteError) {
        // The NFT exists; the share stays so that completePublish can reuse the same file.
        throw new OceanToolError(
          `publish incomplete: NFT ${error.nftAddress} was created (datatokens: ${error.datatokens.join(', ') || 'none'}${
            error.stored?.txHash ? `, metadata tx ${error.stored.txHash}` : ''
          }). An operator must run completePublish for that NFT. Cause: ${concise('publish', (error as Error).cause ?? error).message}`
        )
      }
      if (share) await this.removeShare(share.rowId, share.shareId, share.secretId)
      throw concise('publish', error)
    }
  }

  /** Re-hashes the file, creates a password-protected share and returns its URL file object. */
  private async shareNextcloudFile(job: JobRecord, prepared: PublishPrepared) {
    const path = prepared.nextcloudPath as string
    const sha256 = await this.nextcloud.sha256(path)
    if (sha256 !== prepared.expectedSha256)
      throw new OceanToolError(`${path} changed since it was confirmed (sha256 differs); publish it again`)

    const password = randomBytes(24).toString('base64url')
    this.registry.register(password)
    const secretId = await this.secrets.putSystemSecret(`Nextcloud share password for ${path} (job ${job.id})`, password)
    const expiresAt = new Date(Date.now() + this.config.NEXTCLOUD_SHARE_DAYS * DAY_MS)
    let created
    try {
      created = await this.nextcloud.createShare(path, password, expiresAt, `nautilus-mcp job ${job.id}`)
    } catch (error) {
      await this.secrets.destroySystemSecret(secretId).catch(() => undefined)
      throw concise('creating the Nextcloud share', error)
    }
    const [row] = await this.db.db
      .insert(shares)
      .values({
        shareId: created.shareId,
        path,
        sha256,
        passwordSecretId: secretId,
        jobId: job.id,
        createdBySub: job.requestedBySub,
        expiresAt: new Date(created.expiresAt)
      })
      .returning({ id: shares.id })

    const authorization = `Basic ${Buffer.from(`${created.authUser}:${password}`).toString('base64')}`
    this.registry.register(authorization)
    const file: UrlFileObject = {
      type: FileObjectType.URL,
      url: created.url,
      method: 'GET',
      headers: { Authorization: authorization }
    }
    return { file, share: { rowId: row.id, shareId: created.shareId, secretId } }
  }

  /** Resolves each header's secret for the file's URL, as the requester. */
  private async urlFile(job: JobRecord, input: { url: string; headers?: Record<string, { secretRef: string }> }) {
    const headers: Record<string, string> = {}
    for (const [name, { secretRef }] of Object.entries(input.headers ?? {})) {
      try {
        headers[name] = await this.secrets.resolve(secretRef, { ownerSub: job.requestedBySub, destinationUrl: input.url })
      } catch (error) {
        throw new OceanToolError(`header ${name}: ${(error as Error).message}`)
      }
    }
    const file: UrlFileObject = { type: FileObjectType.URL, url: input.url, method: 'GET' }
    if (Object.keys(headers).length) file.headers = headers
    return file
  }

  private async pricing(nautilus: Nautilus, input: PublishInput): Promise<PricingConfigWithoutOwner> {
    if (input.pricing.type === 'free') return { type: 'free' }
    const token = await this.nautilus.paymentToken()
    const fixedRateAddress = nautilus.getOceanConfig().fixedRateExchangeAddress
    if (!fixedRateAddress) throw new OceanToolError('the chain config has no fixed-rate exchange')
    return {
      type: 'fixed',
      freCreationParams: {
        fixedRateAddress,
        baseTokenAddress: token.address,
        baseTokenDecimals: token.decimals,
        datatokenDecimals: 18,
        fixedRate: input.pricing.price,
        marketFee: '0',
        marketFeeCollector: ZeroAddress
      }
    }
  }

  private async removeShare(rowId: string, shareId: string, secretId: string): Promise<string[]> {
    const problems: string[] = []
    await this.nextcloud.deleteShare(shareId).catch((error) => problems.push(`share ${shareId}: ${(error as Error).message}`))
    await this.secrets
      .destroySystemSecret(secretId)
      .catch((error) => problems.push(`password of share ${shareId}: ${(error as Error).message}`))
    await this.db.db.update(shares).set({ revokedAt: new Date() }).where(eq(shares.id, rowId))
    if (problems.length) this.logger.warn({ problems }, 'ocean: share cleanup incomplete')
    return problems
  }

  // edit_asset / set_price / revoke_asset -------------------------------------------------

  private async edit(job: JobRecord, ctx: WorkerContext): Promise<JobOutcome> {
    const input = job.input as unknown as EditInput
    const nautilus = await this.instance(ctx)
    const asset = await this.assetOf(nautilus, input.did)
    const builder = new AssetBuilder(asset).setIssuer(await this.nautilus.ddoSigner().getIssuer())
    if (input.name) builder.setName(input.name)
    if (input.description) builder.setDescription(input.description)
    if (input.author) builder.setAuthor(input.author)
    if (input.license) {
      const current = getMetadata(asset).license
      builder.setLicense(current && typeof current === 'object' ? { ...current, name: input.license } : input.license)
    }
    if (input.licenseDocumentUrl) {
      const details = input.licenseDocumentDetails ?? (input.licenseDocumentUrl === cc0LegalCode ? cc0Details : undefined)
      if (!details) throw new OceanToolError('supply the license document SHA-256 and file type')
      builder.setLicense(withLicenseDocument(getMetadata(asset).license, input.licenseDocumentUrl, details))
    }
    if (input.copyrightHolder) builder.setCopyrightHolder(input.copyrightHolder)
    if (input.participantCredentialUrl) builder.setProvidedBy(input.participantCredentialUrl)
    if (input.verifiedAccess === 'Gaia-X Participant') {
      applyParticipantPolicy(builder)
      if (input.allowAllEthAddresses) {
        builder.removeCredentialAddresses(CredentialListTypes.ALLOW, allowedAddressesOf(getCredentials(asset)))
          .addCredentialAddresses(CredentialListTypes.ALLOW, ['*'])
      }
    }
    if (input.accessDuration) {
      const { serviceId, seconds } = input.accessDuration
      if (!getServices(asset).some(s => s.id === serviceId && s.type === 'access'))
        throw new OceanToolError('the confirmed access service is no longer available')
      builder.addService(new ServiceBuilder({ asset, serviceId }).setTimeout(seconds).build())
    }
    if (input.addTags?.length) builder.addTags(input.addTags)
    if (input.addAllowedAddresses?.length) builder.addCredentialAddresses(CredentialListTypes.ALLOW, input.addAllowedAddresses)
    if (input.removeAllowedAddresses?.length) {
      builder.removeCredentialAddresses(CredentialListTypes.ALLOW, input.removeAllowedAddresses)
    }
    const updated = builder.build()
    if (input.removeAllowedAddresses?.length && !allowedAddressesOf(updated.ddo.credentials).length)
      throw new OceanToolError('the allow list would become empty')
    let result: PublishResponse
    try {
      result = await nautilus.edit(updated, { waitForIndexer: INDEXER_WAIT })
    } catch (error) {
      const published = (error as { published?: PublishResponse }).published
      if (!published) throw concise('edit', error)
      result = published
    }
    const txHashes = publishTxHashes(result)
    return { did: input.did, txHashes, result: { did: input.did, indexed: result.indexed ?? false, txHashes } }
  }

  private async setPrice(job: JobRecord, ctx: WorkerContext): Promise<JobOutcome> {
    const input = job.input as unknown as SetPriceInput
    const nautilus = await this.instance(ctx)
    const asset = await this.assetOf(nautilus, input.did)
    try {
      const receipt = await nautilus.setServicePrice(asset, input.serviceId, input.price)
      return {
        did: input.did,
        txHashes: [receipt.hash],
        result: { did: input.did, serviceId: input.serviceId, price: input.price, txHash: receipt.hash }
      }
    } catch (error) {
      throw concise('setting the price', error)
    }
  }

  private async revoke(job: JobRecord, ctx: WorkerContext): Promise<JobOutcome> {
    const input = job.input as unknown as RevokeInput
    const nautilus = await this.instance(ctx)
    const asset = await this.assetOf(nautilus, input.did)
    let txHash: string | undefined
    try {
      txHash = (await nautilus.setAssetLifecycleState(asset, LifecycleStates.REVOKED_BY_PUBLISHER))?.hash
    } catch (error) {
      throw concise('revoking', error)
    }
    const rows = await this.db.db
      .select()
      .from(shares)
      .where(and(eq(shares.did, input.did), isNull(shares.revokedAt)))
    const problems: string[] = []
    for (const row of rows) problems.push(...(await this.removeShare(row.id, row.shareId, row.passwordSecretId)))
    return {
      did: input.did,
      txHashes: txHash ? [txHash] : [],
      result: {
        did: input.did,
        lifecycleState: 'REVOKED_BY_PUBLISHER',
        txHash,
        sharesDeleted: rows.map((row) => row.path),
        problems
      }
    }
  }

  // access_asset / start_compute / get_compute_result ------------------------------------

  /**
   * Streams `url` (a bearer download link) into the requester's inbox. The URL never leaves
   * this method. The node is untrusted: the download has an overall timeout
   * (`DOWNLOAD_TIMEOUT_SECONDS`), a byte cap (`MAX_DOWNLOAD_BYTES`, or the size the asset
   * declares when smaller), follows same-origin redirects only, and stops when the job is
   * aborted.
   */
  private async deliverUrl(
    url: string,
    username: string,
    fallbackName: string,
    signal: AbortSignal,
    declaredSize?: unknown
  ): Promise<string> {
    this.registry.register(url)
    const limits = downloadLimits()
    const maxBytes = effectiveMaxBytes(limits.maxBytes, declaredSize)
    const timeout = AbortSignal.timeout(limits.timeoutMs)
    const combined = AbortSignal.any([signal, timeout])
    const why = (fallback: string) =>
      timeout.aborted
        ? `the download from the node timed out after ${limits.timeoutMs / 1000} s`
        : signal.aborted
          ? 'the download was aborted (the job passed its deadline)'
          : fallback

    let response: Response
    try {
      response = await fetchSameOrigin(url, { signal: combined })
    } catch (error) {
      throw new OceanToolError(error instanceof DownloadError ? error.message : why('the download from the node failed (network error)'))
    }
    if (!response.ok || !response.body) {
      await response.body?.cancel().catch(() => undefined)
      throw new OceanToolError(`the download from the node failed: HTTP ${response.status}`)
    }
    try {
      assertContentLength(response.headers.get('content-length'), maxBytes)
    } catch (error) {
      await response.body.cancel().catch(() => undefined)
      throw new OceanToolError((error as Error).message)
    }
    const name = safeFileName(dispositionFileName(response.headers.get('content-disposition')) ?? '', fallbackName)
    try {
      return await this.nextcloud.deliverToInbox(
        username,
        name,
        limitBytes(response.body as ReadableStream<Uint8Array>, maxBytes),
        { signal: combined }
      )
    } catch (error) {
      if (timeout.aborted || signal.aborted) throw new OceanToolError(why(''))
      throw error
    }
  }

  /** Prices a service as it is now (price + publish-market fee), refusing an untrusted node. */
  private async priceNow(nautilus: Nautilus, asset: unknown, serviceId: string | undefined, type: 'access' | 'compute' | undefined) {
    const price = await priceService(this.nautilus, nautilus, asset, serviceId, type)
    assertTrustedEndpoint(price.serviceEndpoint, this.config.TRUSTED_NODES, `service ${price.serviceId}`)
    return price
  }

  /** The sum of the node's provider fees, refusing any not in PAYMENT_TOKEN. */
  private async providerFeesOf(fees: Array<{ token: string; amount: bigint }>): Promise<bigint> {
    const token = await this.nautilus.paymentToken()
    let total = 0n
    for (const fee of fees) total += inPaymentToken('provider fee', fee, token.address)
    return total
  }

  private async access(job: JobRecord, ctx: WorkerContext): Promise<JobOutcome> {
    const input = job.input as unknown as Required<AccessInput>
    const nautilus = await this.instance(ctx)
    const asset = await this.assetOf(nautilus, input.did)
    const price = await this.priceNow(nautilus, asset, input.serviceId, 'access').catch((error) => {
      throw concise('pricing the service', error)
    })
    ctx.signal.throwIfAborted()
    let access
    try {
      access = await nautilus.access({
        assetDid: input.did,
        serviceId: price.serviceId,
        // The provider fee alone cannot exceed the entire approved spend. The settlement
        // hook then checks it together with every charge of the order the SDK will send.
        maxProviderFee: this.config.PAYMENT_TOKEN
          ? { token: this.config.PAYMENT_TOKEN, amount: job.spendEstimate }
          : [],
        beforeSettlement: async (charges) => {
          let total = 0n
          for (const charge of charges)
            total += inPaymentToken('order charge', charge, this.config.PAYMENT_TOKEN ?? '')
          await ctx.checkSpend(total.toString())
          ctx.signal.throwIfAborted()
        }
      })
    } catch (error) {
      throw concise('ordering', error)
    }
    const metadata = getMetadata(asset) as { name?: string; additionalInformation?: Record<string, unknown> }
    const fallback = safeFileName(metadata.name ?? '', 'download')
    const deliveredTo = await this.deliverUrl(
      access.url,
      job.requestedByUsername,
      fallback,
      ctx.signal,
      metadata.additionalInformation?.['nautilus-mcp:size']
    )
    return {
      did: input.did,
      txHashes: access.reusedOrder ? [] : [access.transferTxId],
      result: {
        deliveredTo,
        reusedOrder: access.reusedOrder,
        transferTxId: access.transferTxId,
        did: access.did,
        serviceId: access.serviceId
      }
    }
  }

  private async compute(job: JobRecord, ctx: WorkerContext): Promise<JobOutcome> {
    const input = job.input as unknown as ComputeInput
    const nautilus = await this.instance(ctx, input.free ? ctx.signal : undefined)
    const [dataset, algorithm] = await Promise.all([
      this.assetOf(nautilus, input.datasetDid),
      this.assetOf(nautilus, input.algorithmDid)
    ])
    /** Both orders as they are priced now (price + publish-market fee). */
    const priceOrders = async () => {
      const [datasetPrice, algorithmPrice] = await Promise.all([
        this.priceNow(nautilus, dataset, input.datasetServiceId, 'compute'),
        this.priceNow(nautilus, algorithm, input.algorithmServiceId, undefined)
      ])
      return { datasetPrice, algorithmPrice, orders: datasetPrice.amount + algorithmPrice.amount }
    }
    const priced = await priceOrders().catch((error) => {
      throw concise('pricing the job', error)
    })
    let orders = priced.orders
    await ctx.checkSpend(orders.toString())
    ctx.signal.throwIfAborted()

    // The node quotes its provider fees and the escrow only now. Each goes through the spend
    // check with everything else the job pays (cumulative), the orders priced again.
    let providerFees = 0n
    let refusal: unknown
    const refuse = (what: string, error: unknown) => {
      refusal ??= error
      this.logger.warn({ jobId: job.id, err: (error as Error).message }, `ocean: ${what} refused`)
      return false
    }
    const inputs = {
      dataset: { did: input.datasetDid, serviceId: priced.datasetPrice.serviceId },
      algorithm: { did: input.algorithmDid, serviceId: priced.algorithmPrice.serviceId },
      computeEnv: input.computeEnv
    }
    let result
    let txHashes: string[] = []
    try {
      if (input.free) {
        assertFreeComputeServices(priced.datasetPrice, priced.algorithmPrice)
        if (job.input.orderFreeInputs !== true || job.input.freeOrderGasQuoted !== true)
          throw new OceanToolError('request a new confirmation covering the network gas for the free compute input orders')
        const free = await nautilus.freeCompute({ ...inputs, orderFreeInputs: true, signal: ctx.signal })
        result = free
        txHashes = [...new Set(Object.values(free.orders ?? {}))]
      } else {
        const paid = await nautilus.compute({
          ...inputs,
          maxJobDuration: input.maxJobDurationSeconds,
          paymentToken: this.config.PAYMENT_TOKEN,
          confirmProviderFees: async (fees) => {
            try {
              providerFees = await this.providerFeesOf(fees)
              orders = (await priceOrders()).orders
              await ctx.checkSpend((orders + providerFees).toString())
              return true
            } catch (error) {
              return refuse('provider fee', error)
            }
          },
          confirmEscrowPayment: async (payment) => {
            try {
              if (!(await this.nautilus.allowEscrowPayment(payment)))
                throw new OceanToolError('the escrow payment is not in PAYMENT_TOKEN or is above MAX_PER_ORDER')
              orders = (await priceOrders()).orders
              await ctx.checkSpend((orders + providerFees + payment.amount).toString())
              return true
            } catch (error) {
              return refuse('escrow payment', error)
            }
          }
        })
        result = paid
        txHashes = [...new Set(Object.values(paid.orders))]
      }
    } catch (error) {
      throw concise('starting the compute job', refusal ?? error)
    }
    const jobId = result.jobs[0]?.jobId
    if (!jobId) throw new OceanToolError('the node returned no compute job')
    return {
      did: input.datasetDid,
      txHashes,
      result: { jobId, did: input.datasetDid, algorithmDid: input.algorithmDid, environment: result.environment.id, txHashes }
    }
  }

  private async computeResult(job: JobRecord, ctx: WorkerContext): Promise<JobOutcome> {
    const input = job.input as unknown as { jobId: string; resultIndex?: number; filename?: string; filesize?: unknown }
    const nautilus = await this.instance(ctx)
    // The same limits as a download: the node streams the result.
    const limits = downloadLimits()
    const maxBytes = effectiveMaxBytes(limits.maxBytes, input.filesize)
    const timeout = AbortSignal.timeout(limits.timeoutMs)
    const signal = AbortSignal.any([ctx.signal, timeout])
    let stream
    try {
      stream = await nautilus.streamComputeResult({ jobId: input.jobId, resultIndex: input.resultIndex })
    } catch (error) {
      throw concise('reading the compute result', error)
    }
    const name = safeFileName(`compute-${input.jobId.slice(-12)}-${input.filename ?? 'outputs.tar'}`, 'compute-result')
    let deliveredTo: string
    try {
      deliveredTo = await this.nextcloud.deliverToInbox(
        job.requestedByUsername,
        name,
        limitBytes(abortableStream(stream, signal), maxBytes),
        { signal }
      )
    } catch (error) {
      if (timeout.aborted) throw new OceanToolError(`reading the compute result timed out after ${limits.timeoutMs / 1000} s`)
      if (ctx.signal.aborted) throw new OceanToolError('reading the compute result was aborted (the job passed its deadline)')
      throw error
    }
    return { result: { deliveredTo, jobId: input.jobId } }
  }
}
