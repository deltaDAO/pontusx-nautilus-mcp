import { z } from 'zod'

/**
 * Request bodies and parameters of the `/api/v1` API, with the field names signer-server
 * clients send. Unknown fields (such as a `walletId`) are dropped, not trusted.
 */

/** A 400. The message names fields and rules only, never the submitted values. */
export class RequestValidationError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'RequestValidationError'
  }
}

const hex = /^0x[0-9a-fA-F]*$/
const MAX_MESSAGE_LENGTH = 64 * 1024
/** setMetaData carries the encrypted DDO, which can be large. */
const MAX_DATA_HEX_LENGTH = 2 * 1024 * 1024

export const signMessageBody = z
  .object({
    message: z.string().min(1).max(MAX_MESSAGE_LENGTH).optional(),
    rawMessage: z.string().max(MAX_MESSAGE_LENGTH).regex(hex, 'must be 0x-prefixed hex').optional()
  })
  .refine((body) => (body.message === undefined) !== (body.rawMessage === undefined), {
    message: 'exactly one of message or rawMessage is required'
  })

export const sendTransactionBody = z.object({
  chainId: z.coerce.number().int().positive(),
  to: z.string().regex(/^0x[0-9a-fA-F]{40}$/, 'must be a 0x address'),
  data: z
    .string()
    .max(MAX_DATA_HEX_LENGTH)
    .regex(/^0x([0-9a-fA-F]{2})*$/, 'must be 0x-prefixed hex bytes')
    .default('0x'),
  value: z
    .string()
    .regex(/^(\d{1,78}|0x[0-9a-fA-F]{1,64})$/, 'must be an amount in wei')
    .default('0')
})

export const chainIdQuery = z.object({ chainId: z.coerce.number().int().positive() })

export const txHashParam = z.string().regex(/^0x[0-9a-fA-F]{64}$/, 'must be a 32-byte transaction hash')

export function parseInput<T extends z.ZodType>(schema: T, input: unknown): z.output<T> {
  const result = schema.safeParse(input ?? {})
  if (result.success) return result.data
  const summary = result.error.issues
    .map((issue) => `${issue.path.join('.') || '(body)'}: ${issue.message}`)
    .join('; ')
  throw new RequestValidationError(summary)
}
