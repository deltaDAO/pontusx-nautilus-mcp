import { z } from 'zod'
import { bool, csv, csvList, httpsUrl } from './env.js'

const allowHttp = process.env.ALLOW_INSECURE_HTTP === 'true'
const url = httpsUrl(allowHttp)
const address = z.string().regex(/^0x[0-9a-fA-F]{40}$/, 'must be a 0x address')
const decimal = z.string().regex(/^\d+(\.\d+)?$/, 'must be a decimal number')

/**
 * Gateway configuration. Every key is an environment variable; secrets may also be given
 * as `<NAME>_FILE` pointing at a mounted file. Defaults are what `setup keycloak` creates.
 */
export const gatewayConfigSchema = z
  .object({
    NODE_ENV: z.enum(['development', 'production', 'test']).default('production'),
    PORT: z.coerce.number().int().default(3000),
    /** The public base URL of the gateway; the MCP endpoint is `${PUBLIC_URL}/mcp`. */
    PUBLIC_URL: url,
    LOG_LEVEL: z.enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace']).default('info'),

    // Keycloak (existing realm)
    KEYCLOAK_ISSUER: url,
    KEYCLOAK_GATEWAY_CLIENT_ID: z.string().default('nautilus-mcp-gateway'),
    KEYCLOAK_GATEWAY_CLIENT_SECRET: z.string().min(16),
    /**
     * Clients whose tokens may call /mcp (`azp`). Keycloak can add the gateway audience to
     * tokens of other realm clients, so the audience alone is not enough.
     */
    KEYCLOAK_MCP_ALLOWED_CLIENTS: csvList('nautilus-mcp-client'),
    KEYCLOAK_SIGNER_CLIENT_ID: z.string().default('nautilus-signer-caller'),
    KEYCLOAK_SIGNER_CLIENT_SECRET: z.string().min(16),
    /** 32+ random bytes (base64) encrypting the web-page session cookie. */
    SESSION_SECRET: z.string().min(43),

    // Storage
    DATABASE_URL: z.string().startsWith('postgres'),
    /** Connection of the INSERT-only `audit_writer` role. */
    AUDIT_DATABASE_URL: z.string().startsWith('postgres'),
    /** Connection of the read-only `audit_reader` role; enables audit_query. */
    AUDIT_READER_DATABASE_URL: z.string().startsWith('postgres').optional(),

    // Chain and Ocean
    CHAIN_ID: z.coerce.number().int().positive(),
    RPC_URL: url,
    VERIFICATION_RPC_URL: url.optional(),
    OCEAN_NODE_URL: url,
    /** Nodes the gateway may publish to and present credentials for. Defaults to OCEAN_NODE_URL. */
    TRUSTED_NODES: csv,
    REMOTE_STORE: z.enum(['s3', 'ipfs']).default('s3'),
    S3_ENDPOINT: z.string().optional(),
    S3_REGION: z.string().optional(),
    S3_BUCKET: z.string().optional(),
    S3_FORCE_PATH_STYLE: bool,
    S3_WRITE_ACCESS_KEY_ID: z.string().optional(),
    S3_WRITE_SECRET_ACCESS_KEY: z.string().optional(),
    S3_READ_ACCESS_KEY_ID: z.string().optional(),
    S3_READ_SECRET_ACCESS_KEY: z.string().optional(),
    IPFS_UPLOAD_URL: z.string().optional(),

    // Signer (separate pod)
    SIGNER_URL: url,
    /** mTLS client certificate for gateway -> signer (PEM files). */
    SIGNER_TLS_CERT: z.string().optional(),
    SIGNER_TLS_KEY: z.string().optional(),
    SIGNER_TLS_CA: z.string().optional(),

    // walt.id (through the route-allowlist proxy)
    WALTID_URL: url,
    WALTID_WALLET_ID: z.string().optional(),
    WALTID_DID: z.string().optional(),
    /** Hosts allowed as openid4vp request_uri / response_uri targets. */
    TRUSTED_VERIFIERS: csv,
    GAIAX_TRUSTED_ISSUERS: csv,
    GAIAX_CREDENTIAL_TYPES: csvList('gx:LegalPerson'),

    // Nextcloud
    NEXTCLOUD_URL: url,
    NEXTCLOUD_USER: z.string().default('ocean-publisher'),
    NEXTCLOUD_APP_PASSWORD: z.string().min(8),
    NEXTCLOUD_PUBLISH_FOLDER: z.string().default('Data Space - Publish'),
    NEXTCLOUD_INBOX_FOLDER: z.string().default('Data Space - Inbox'),
    NEXTCLOUD_SHARE_DAYS: z.coerce.number().int().positive().default(365),

    // Secrets
    SECRETS_BACKEND: z.enum(['openbao', 'env']).default('openbao'),
    BAO_ADDR: url.optional(),
    BAO_AUTH: z.enum(['kubernetes', 'token']).default('kubernetes'),
    BAO_ROLE: z.string().default('nautilus-mcp-gateway'),
    BAO_TOKEN: z.string().optional(),
    BAO_KV_MOUNT: z.string().default('nautilus-secrets'),
    BAO_CA_CERT: z.string().optional(),

    // Spend limits (in units of the payment token)
    PAYMENT_TOKEN: address.optional(),
    MAX_PER_ORDER: decimal.default('0'),
    MAX_PER_USER_DAY: decimal.default('0'),
    MAX_PER_WALLET_DAY: decimal.default('0'),
    MAX_PENDING_JOBS_PER_USER: z.coerce.number().int().positive().default(5),
    JOB_DEADLINE_MINUTES: z.coerce.number().int().positive().default(30),
    /** How long the worker waits for an aborted job to wind down before the queue moves on. */
    DEADLINE_GRACE_SECONDS: z.coerce.number().int().positive().default(60),
    /** Downloads (access, compute results) fetched by the worker into Nextcloud. */
    DOWNLOAD_TIMEOUT_SECONDS: z.coerce.number().int().positive().default(600),
    MAX_DOWNLOAD_BYTES: z.coerce.number().int().positive().default(5 * 1024 ** 3),
    NEXTCLOUD_UPLOAD_TIMEOUT_SECONDS: z.coerce.number().int().positive().default(900),

    ALLOW_INSECURE_HTTP: bool
  })
  .superRefine((config, ctx) => {
    if (config.REMOTE_STORE === 's3') {
      for (const key of [
        'S3_ENDPOINT',
        'S3_BUCKET',
        'S3_WRITE_ACCESS_KEY_ID',
        'S3_WRITE_SECRET_ACCESS_KEY',
        'S3_READ_ACCESS_KEY_ID',
        'S3_READ_SECRET_ACCESS_KEY'
      ] as const)
        if (!config[key]) ctx.addIssue({ code: 'custom', path: [key], message: 'required when REMOTE_STORE=s3' })
    }
    if (config.REMOTE_STORE === 'ipfs' && !config.IPFS_UPLOAD_URL)
      ctx.addIssue({ code: 'custom', path: ['IPFS_UPLOAD_URL'], message: 'required when REMOTE_STORE=ipfs' })
    if (config.SECRETS_BACKEND === 'openbao' && !config.BAO_ADDR)
      ctx.addIssue({ code: 'custom', path: ['BAO_ADDR'], message: 'required when SECRETS_BACKEND=openbao' })
    if (config.BAO_AUTH === 'token' && config.SECRETS_BACKEND === 'openbao' && !config.BAO_TOKEN)
      ctx.addIssue({ code: 'custom', path: ['BAO_TOKEN'], message: 'required when BAO_AUTH=token' })
    if (config.NODE_ENV === 'production') {
      if (config.DATABASE_URL === config.AUDIT_DATABASE_URL)
        ctx.addIssue({
          code: 'custom',
          path: ['AUDIT_DATABASE_URL'],
          message: 'must use the separate INSERT-only audit_writer role in production'
        })
      if (config.SECRETS_BACKEND === 'env')
        ctx.addIssue({ code: 'custom', path: ['SECRETS_BACKEND'], message: 'env secrets are for development only' })
      if (config.ALLOW_INSECURE_HTTP)
        ctx.addIssue({ code: 'custom', path: ['ALLOW_INSECURE_HTTP'], message: 'not allowed in production' })
      if (!config.SIGNER_TLS_CERT || !config.SIGNER_TLS_KEY || !config.SIGNER_TLS_CA)
        ctx.addIssue({ code: 'custom', path: ['SIGNER_TLS_CERT'], message: 'mTLS to the signer is required in production' })
    }
  })
  .transform((config) => ({
    ...config,
    TRUSTED_NODES: config.TRUSTED_NODES.length ? config.TRUSTED_NODES : [config.OCEAN_NODE_URL]
  }))

export type GatewayConfig = z.output<typeof gatewayConfigSchema>

/** Signer configuration. The signer is the only process with signing access in OpenBao. */
export const signerConfigSchema = z
  .object({
    NODE_ENV: z.enum(['development', 'production', 'test']).default('production'),
    PORT: z.coerce.number().int().default(3001),
    LOG_LEVEL: z.enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace']).default('info'),
    KEYCLOAK_ISSUER: url,
    /** The audience the caller's token must carry (Audience mapper on the caller client). */
    SIGNER_AUDIENCE: z.string().default('nautilus-signer'),
    /** Keycloak client ids allowed to call the signer (matched against `azp`). */
    SIGNER_ALLOWED_CLIENTS: csvList('nautilus-signer-caller'),
    CHAIN_ID: z.coerce.number().int().positive(),
    RPC_URL: url,
    KEY_BACKEND: z.enum(['openbao', 'local']).default('openbao'),
    BAO_ADDR: url.optional(),
    BAO_AUTH: z.enum(['kubernetes', 'token']).default('kubernetes'),
    BAO_ROLE: z.string().default('nautilus-signer'),
    BAO_TOKEN: z.string().optional(),
    BAO_SECP_MOUNT: z.string().default('secp'),
    BAO_CA_CERT: z.string().optional(),
    /** The wallet address held by the plugin. */
    WALLET_ADDRESS: address.optional(),
    /** Development only: a raw private key for KEY_BACKEND=local. */
    LOCAL_PRIVATE_KEY: z.string().optional(),
    /** JSON file with the transaction policy; defaults are derived from the Ocean ABIs. */
    POLICY_FILE: z.string().optional(),
    TLS_CERT: z.string().optional(),
    TLS_KEY: z.string().optional(),
    /** CA that issued the gateway's client certificate; enables mandatory mTLS. */
    TLS_CLIENT_CA: z.string().optional(),
    RECEIPT_TIMEOUT_SECONDS: z.coerce.number().int().positive().default(180),
    ALLOW_INSECURE_HTTP: bool
  })
  .superRefine((config, ctx) => {
    if (config.KEY_BACKEND === 'local' && config.NODE_ENV === 'production')
      ctx.addIssue({ code: 'custom', path: ['KEY_BACKEND'], message: 'a local key is not allowed in production' })
    if (config.KEY_BACKEND === 'local' && !config.LOCAL_PRIVATE_KEY)
      ctx.addIssue({ code: 'custom', path: ['LOCAL_PRIVATE_KEY'], message: 'required when KEY_BACKEND=local' })
    if (config.KEY_BACKEND === 'openbao') {
      if (!config.BAO_ADDR) ctx.addIssue({ code: 'custom', path: ['BAO_ADDR'], message: 'required' })
      if (!config.WALLET_ADDRESS) ctx.addIssue({ code: 'custom', path: ['WALLET_ADDRESS'], message: 'required' })
    }
    if (config.NODE_ENV === 'production' && (!config.TLS_CERT || !config.TLS_KEY || !config.TLS_CLIENT_CA))
      ctx.addIssue({ code: 'custom', path: ['TLS_CLIENT_CA'], message: 'mTLS is required in production' })
  })

export type SignerConfig = z.output<typeof signerConfigSchema>
