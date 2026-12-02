import { readFileSync } from 'node:fs'
import { z } from 'zod'

/** A comma separated list; empty entries are dropped. */
export const csvList = (fallback = '') =>
  z
    .string()
    .default(fallback)
    .transform((value) =>
      value
        .split(',')
        .map((entry) => entry.trim())
        .filter(Boolean)
    )

export const csv = csvList()

export const bool = z
  .enum(['true', 'false', '1', '0', ''])
  .default('false')
  .transform((value) => value === 'true' || value === '1')

export const httpsUrl = (allowHttp: boolean) =>
  z
    .string()
    .url()
    .refine(
      (value) => allowHttp || value.startsWith('https://'),
      'must be an https:// URL (set ALLOW_INSECURE_HTTP=true only for local development)'
    )
    .transform((value) => value.replace(/\/+$/, ''))

/**
 * `_FILE` variables passed on as paths: the consumer reads the file itself (nautilus reads
 * the access key file again after the key is refused, to pick up a rotated key).
 */
export const PATH_VARIABLES: ReadonlySet<string> = new Set(['PONTUSX_ACCESS_KEY_FILE', 'POLICY_FILE'])

/**
 * Reads `NAME`, or the file named by `NAME_FILE` when set. Kubernetes and compose secrets
 * are mounted as files, so a secret never has to appear in the environment of the pod.
 */
export function withFileSecrets(env: NodeJS.ProcessEnv): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [key, value] of Object.entries(env)) {
    // An empty variable counts as unset, so compose `${VAR:-}` lines can be left blank.
    if (value === undefined || value === '') continue
    if (PATH_VARIABLES.has(key)) {
      out[key] = value
      continue
    }
    if (key.endsWith('_FILE')) {
      const target = key.slice(0, -'_FILE'.length)
      if (!env[target]) out[target] = readFileSync(value, 'utf8').trim()
      continue
    }
    out[key] = value
  }
  return out
}

/**
 * Parses the environment with `schema` and fails with one message that names every
 * missing or invalid key, so an operator fixes the configuration in one go.
 */
export function loadConfig<T extends z.ZodType>(
  schema: T,
  env: NodeJS.ProcessEnv = process.env
): z.output<T> {
  const result = schema.safeParse(withFileSecrets(env))
  if (result.success) return result.data

  const lines = result.error.issues.map(
    (issue) => `  - ${issue.path.join('.') || '(root)'}: ${issue.message}`
  )
  throw new Error(`Invalid configuration:\n${lines.join('\n')}`)
}
