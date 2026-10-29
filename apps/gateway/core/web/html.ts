import type { Response } from 'express'

/** Security headers of every page the gateway serves (no JavaScript, no third-party content). */
export const PAGE_HEADERS: Record<string, string> = {
  'Content-Security-Policy':
    "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
  'Referrer-Policy': 'same-origin',
  'Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Cross-Origin-Opener-Policy': 'same-origin'
}

export function setPageHeaders(res: Response): void {
  for (const [name, value] of Object.entries(PAGE_HEADERS)) res.setHeader(name, value)
}

const ESCAPES: Record<string, string> = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
  '`': '&#96;'
}

export function escapeHtml(value: unknown): string {
  return String(value ?? '').replace(/[&<>"'`]/g, (char) => ESCAPES[char])
}

/** Tagged template that escapes every interpolation except values wrapped with `raw()`. */
export function html(strings: TemplateStringsArray, ...values: unknown[]): Raw {
  let out = strings[0]
  values.forEach((value, index) => {
    out += renderValue(value) + strings[index + 1]
  })
  return new Raw(out)
}

export class Raw {
  constructor(readonly value: string) {}
  toString(): string {
    return this.value
  }
}

export const raw = (value: string) => new Raw(value)

function renderValue(value: unknown): string {
  if (value instanceof Raw) return value.value
  if (Array.isArray(value)) return value.map(renderValue).join('')
  return escapeHtml(value)
}

const STYLE = `
  body { font: 15px/1.5 system-ui, sans-serif; max-width: 46rem; margin: 2rem auto; padding: 0 1rem; color: #1b1f24; background: #fff; }
  h1 { font-size: 1.4rem; }
  .card { border: 1px solid #d0d7de; border-radius: 8px; padding: 1rem 1.25rem; margin: 1rem 0; }
  .warn { border-color: #d4a72c; background: #fff8c5; }
  .error { border-color: #cf222e; background: #ffebe9; }
  .ok { border-color: #1a7f37; background: #dafbe1; }
  dl { display: grid; grid-template-columns: max-content 1fr; gap: .3rem 1rem; margin: 0; }
  dt { font-weight: 600; } dd { margin: 0; overflow-wrap: anywhere; }
  pre { white-space: pre-wrap; overflow-wrap: anywhere; background: #f6f8fa; padding: .5rem; border-radius: 6px; margin: 0; }
  label { display: block; font-weight: 600; margin-top: .8rem; }
  input[type=text], input[type=password], textarea { width: 100%; box-sizing: border-box; padding: .5rem; font: inherit; }
  textarea { min-height: 6rem; font-family: ui-monospace, monospace; }
  button { margin: 1rem .5rem 0 0; padding: .5rem 1.2rem; font: inherit; border-radius: 6px; border: 1px solid #8c959f; cursor: pointer; }
  button.primary { background: #1f883d; color: #fff; border-color: #1a7f37; }
  button.danger { background: #fff; color: #cf222e; border-color: #cf222e; }
  table { border-collapse: collapse; width: 100%; } th, td { text-align: left; padding: .3rem .5rem; border-bottom: 1px solid #d0d7de; vertical-align: top; }
  .muted { color: #57606a; font-size: .9rem; }
  @media (prefers-color-scheme: dark) {
    body { color: #e6edf3; background: #0d1117; }
    .card { border-color: #30363d; } pre { background: #161b22; }
    .warn { background: #2e2a12; } .error { background: #3a1517; } .ok { background: #12301b; }
    .muted { color: #8d96a0; } th, td { border-color: #30363d; }
  }
`

export function layout(title: string, body: Raw, user?: string): string {
  return html`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="same-origin">
<title>${title} · nautilus-mcp</title>
<style>${raw(STYLE)}</style>
</head>
<body>
<p class="muted">nautilus-mcp gateway${user ? html` · signed in as <strong>${user}</strong>` : ''}</p>
<h1>${title}</h1>
${body}
</body>
</html>`.value
}

export function sendPage(res: Response, status: number, title: string, body: Raw, user?: string): void {
  setPageHeaders(res)
  res.status(status).type('html').send(layout(title, body, user))
}

export function sendMessage(res: Response, status: number, title: string, message: string, kind: 'error' | 'ok' | 'warn' = 'error', user?: string) {
  sendPage(res, status, title, html`<div class="card ${kind}"><p>${message}</p></div>`, user)
}

/** A key/value list of a flat record; nested values are shown as JSON. */
export function definitionList(record: Record<string, unknown>): Raw {
  const rows = Object.entries(record).map(
    ([key, value]) =>
      html`<dt>${key}</dt><dd>${
        value !== null && typeof value === 'object' ? html`<pre>${JSON.stringify(value, null, 2)}</pre>` : String(value ?? '')
      }</dd>`
  )
  return html`<dl>${rows}</dl>`
}

export function csrfField(token: string): Raw {
  return html`<input type="hidden" name="_csrf" value="${token}">`
}
