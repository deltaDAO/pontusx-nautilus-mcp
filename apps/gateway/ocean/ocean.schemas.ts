import { z } from 'zod'

export const didSchema = z
  .string()
  .trim()
  .regex(/^did:[a-z0-9]+:[A-Za-z0-9._:%-]{1,200}$/, 'must be a DID, e.g. did:ope:…')
export const addressSchema = z.string().regex(/^0x[0-9a-fA-F]{40}$/, 'must be a 0x address')
export const decimalSchema = z.string().regex(/^\d{1,30}(\.\d{1,18})?$/, 'must be a decimal number, e.g. "2.5"')
export const secretRefSchema = z
  .string()
  .regex(/^secret:\/\/(bao|env)\/[A-Za-z0-9_-]{1,128}$/, 'must be a secret reference from request_secret')
export const serviceIdSchema = z.string().trim().min(1).max(128)
/** ocean-node's full compute job id: `0x<64 hex>-<64 hex>`. */
export const computeJobIdSchema = z
  .string()
  .regex(/^0x[0-9a-fA-F]{64}-[0-9a-fA-F]{64}$/, 'must be the full job id that start_compute returned')

const text = (max: number) => z.string().trim().min(1).max(max)

export const nextcloudFileSchema = z.strictObject({
  /** Relative to the Nextcloud publish folder, as nextcloud_browse lists it. */
  nextcloudPath: text(1024)
})

export const urlFileSchema = z.strictObject({
  url: z.string().url().max(2048),
  /** Header name -> secret reference. Values are resolved in the worker, never here. */
  headers: z
    .record(z.string().regex(/^[A-Za-z0-9-]{1,64}$/, 'invalid header name'), z.strictObject({ secretRef: secretRefSchema }))
    .optional()
})

export const pricingSchema = z.discriminatedUnion('type', [
  z.strictObject({ type: z.literal('free') }),
  z.strictObject({ type: z.literal('fixed'), price: decimalSchema })
])

export const publishInputSchema = z.strictObject({
  resumeFromJobId: z.string().uuid().optional().describe('Complete a failed URL publication on its existing NFT, using the same inputs.'),
  name: text(256),
  description: text(10_000),
  author: text(256),
  license: text(256),
  licenseName: text(256).optional().describe('Display name when publishing the pinned CC0 license URL.'),
  tags: z.array(text(64)).max(20).default([]),
  algorithm: z.strictObject({
    language: text(64), version: text(64),
    container: z.strictObject({
      entrypoint: text(256), image: text(256), tag: text(128),
      checksum: z.string().regex(/^sha256:[a-f0-9]{64}$/)
    })
  }).optional().describe('Publish an algorithm with this pinned runtime instead of a dataset.'),
  trustedAlgorithmDids: z.array(didSchema).min(1).max(20).optional().describe('Pin these published algorithms on a compute dataset.'),
  serviceType: z.enum(['access', 'compute']),
  file: z.union([nextcloudFileSchema, urlFileSchema]),
  pricing: pricingSchema,
  /** How long an order stays valid; 0 = forever. */
  timeoutSeconds: z.number().int().min(0).max(315_360_000).default(86_400),
  copyrightHolder: text(256).optional(),
  participantCredentialUrl: z.url({ protocol: /^https$/ }).optional(),
  verifiedAccess: z.literal('Gaia-X Participant').optional(),
  allowedAddresses: z.union([z.array(addressSchema).min(1).max(100), z.tuple([z.literal('*')])]),
  gaiaX: z.boolean().optional()
})
export type PublishInput = z.output<typeof publishInputSchema>

export const editInputSchema = z.strictObject({
  did: didSchema,
  name: text(256).optional(),
  description: text(10_000).optional(),
  author: text(256).optional(),
  license: text(256).optional(),
  copyrightHolder: text(256).optional(),
  participantCredentialUrl: z.url({ protocol: /^https$/ }).optional(),
  licenseDocumentUrl: z.url({ protocol: /^https$/ }).optional(),
  licenseDocumentDetails: z.strictObject({
    sha256: z.string().regex(/^[a-f0-9]{64}$/),
    fileType: text(128)
  }).optional().describe('Digest and media type for the remote license document. Optional for the pinned CC0 legal code.'),
  verifiedAccess: z.literal('Gaia-X Participant').optional(),
  allowAllEthAddresses: z.literal(true).optional(),
  accessDuration: z.strictObject({ serviceId: serviceIdSchema, seconds: z.number().int().min(0).max(315_360_000) }).optional(),
  addTags: z.array(text(64)).max(20).optional(),
  addAllowedAddresses: z.array(addressSchema).max(100).optional(),
  removeAllowedAddresses: z.array(z.union([addressSchema, z.literal('*')])).max(100).optional()
    .describe('To narrow wildcard access, remove * and add the permitted addresses in the same edit.')
})
export type EditInput = z.output<typeof editInputSchema>

export const setPriceInputSchema = z.strictObject({
  did: didSchema,
  serviceId: serviceIdSchema,
  price: decimalSchema
})
export type SetPriceInput = z.output<typeof setPriceInputSchema>

export const revokeInputSchema = z.strictObject({ did: didSchema })
export type RevokeInput = z.output<typeof revokeInputSchema>

export const accessInputSchema = z.strictObject({
  did: didSchema,
  /** Defaults to the asset's first access service. */
  serviceId: serviceIdSchema.optional()
})
export type AccessInput = z.output<typeof accessInputSchema>

export const computeInputSchema = z.strictObject({
  datasetDid: didSchema,
  datasetServiceId: serviceIdSchema.optional(),
  algorithmDid: didSchema,
  algorithmServiceId: serviceIdSchema.optional(),
  free: z.boolean().optional().describe('Request the environment’s free compute service. Requires computeEnv and free dataset and algorithm services.'),
  computeEnv: z.string().trim().min(1).max(256).optional(),
  maxJobDurationSeconds: z.number().int().min(60).max(7 * 24 * 3600).optional(),
  /**
   * The most the node may charge on top of the orders (provider fees and escrow), in the
   * payment token, e.g. "5". Defaults to what is left of MAX_PER_ORDER after the orders.
   */
  maxNodeFees: decimalSchema.optional()
})
export type ComputeInput = z.output<typeof computeInputSchema>

export const computeResultInputSchema = z.strictObject({
  jobId: computeJobIdSchema,
  /** A result's `index` from get_compute_status; defaults to the job's `outputs.tar`. */
  resultIndex: z.number().int().min(0).max(1000).optional()
})
export type ComputeResultInput = z.output<typeof computeResultInputSchema>

export const searchInputSchema = z.strictObject({
  query: text(200),
  type: z.enum(['dataset', 'algorithm']).optional(),
  size: z.number().int().min(1).max(50).default(10),
  from: z.number().int().min(0).max(1000).default(0)
})
export type SearchInput = z.output<typeof searchInputSchema>

export const getAssetInputSchema = z.strictObject({ did: didSchema })
export const listComputeEnvsInputSchema = z.strictObject({})
export const computeStatusInputSchema = z.strictObject({ jobId: computeJobIdSchema })
