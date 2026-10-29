import { IpfsRemoteStore, type RemoteStore, S3RemoteStore } from '@deltadao/nautilus'
import type { GatewayConfig, SecretRegistry } from '../contracts.js'

/** The remote-store values that must never reach the agent (registered with the output guard). */
export function remoteStoreSecrets(c: GatewayConfig): (string | undefined)[] {
  return [c.IPFS_UPLOAD_AUTHORIZATION, c.S3_WRITE_SECRET_ACCESS_KEY, c.S3_READ_SECRET_ACCESS_KEY]
}

/**
 * Where the signed DDO envelope goes: IPFS (default) or the customer's own S3 bucket. nautilus
 * calls `check()` before the first transaction and `verify()` before the metadata transaction.
 */
export function createRemoteStore(c: GatewayConfig, registry: SecretRegistry): RemoteStore {
  for (const value of remoteStoreSecrets(c)) registry.register(value)
  if (c.REMOTE_STORE === 's3') {
    return new S3RemoteStore({
      endpoint: c.S3_ENDPOINT as string,
      nodeEndpoint: c.S3_NODE_ENDPOINT,
      region: c.S3_REGION,
      bucket: c.S3_BUCKET as string,
      prefix: c.S3_PREFIX,
      forcePathStyle: c.S3_FORCE_PATH_STYLE,
      nodeForcePathStyle: c.S3_NODE_FORCE_PATH_STYLE || undefined,
      writeCredentials: {
        accessKeyId: c.S3_WRITE_ACCESS_KEY_ID as string,
        secretAccessKey: c.S3_WRITE_SECRET_ACCESS_KEY as string
      },
      readCredentials: {
        accessKeyId: c.S3_READ_ACCESS_KEY_ID as string,
        secretAccessKey: c.S3_READ_SECRET_ACCESS_KEY as string
      },
      allowInsecureTransport: c.ALLOW_INSECURE_HTTP
    })
  }
  return new IpfsRemoteStore({
    uploadUrl: c.IPFS_UPLOAD_URL as string,
    headers: c.IPFS_UPLOAD_AUTHORIZATION ? { Authorization: c.IPFS_UPLOAD_AUTHORIZATION } : undefined,
    probe: c.IPFS_PROBE === 'upload' ? 'upload' : undefined,
    ...(c.IPFS_VERIFY ? { gatewayUrl: c.IPFS_GATEWAY_URL } : { verify: false as const }),
    allowInsecureTransport: c.ALLOW_INSECURE_HTTP
  })
}

/** Where the store points, for `doctor` and `whoami` (no secrets). */
export function describeRemoteStore(c: GatewayConfig): string {
  if (c.REMOTE_STORE === 's3') return `s3 ${c.S3_NODE_ENDPOINT ?? c.S3_ENDPOINT} bucket ${c.S3_BUCKET}/${c.S3_PREFIX}`
  const host = (url?: string) => (url ? new URL(url).host : 'none')
  return `ipfs upload ${host(c.IPFS_UPLOAD_URL)}, read-back ${c.IPFS_VERIFY ? host(c.IPFS_GATEWAY_URL ?? c.IPFS_UPLOAD_URL) : 'off'}`
}
