import { hostHeaderValidation, originValidation } from '@modelcontextprotocol/node'
import type { NextFunction, Request, Response } from 'express'

/** Probes are called by the kubelet with the pod IP as Host. */
const UNCHECKED = new Set(['/healthz', '/readyz'])
/** Public metadata that browser-based MCP clients may fetch cross-origin. */
const ANY_ORIGIN = /^\/\.well-known\//

/**
 * DNS-rebinding and cross-site protection: the Host header must be PUBLIC_URL's host, and a
 * browser Origin, when present, must be PUBLIC_URL's origin host.
 */
export function hostOriginGuard(publicUrl: string) {
  const hostname = new URL(publicUrl).hostname
  const allowed = [hostname.includes(':') && !hostname.startsWith('[') ? `[${hostname}]` : hostname]
  const validateHost = hostHeaderValidation(allowed)
  const validateOrigin = originValidation(allowed)

  return (req: Request, res: Response, next: NextFunction) => {
    if (UNCHECKED.has(req.path)) return next()
    if (!validateHost(req, res)) return
    if (!ANY_ORIGIN.test(req.path) && !validateOrigin(req, res)) return
    next()
  }
}
