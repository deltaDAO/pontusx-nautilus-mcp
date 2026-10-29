#!/usr/bin/env node
// Generates THIRD_PARTY_NOTICES.md from the installed production dependency tree.
//
//   pnpm install --frozen-lockfile
//   node scripts/third-party-notices.mjs [--output THIRD_PARTY_NOTICES.md]
//
// It walks package.json `dependencies` (not devDependencies) through node_modules with
// Node's resolution algorithm, so it works with pnpm's layout. For every package it
// records the `license` field, and copies LICENSE and NOTICE files verbatim (Apache-2.0
// requires NOTICE files to be passed on). Identical license texts are printed once.
// Platform-specific packages (with `os`/`cpu` fields) are listed without their texts so
// the output does not depend on the machine that generated it.
//
// CI regenerates the file and fails when it differs (.github/workflows/ci.yml). The license
// ALLOWLIST is enforced separately by the Trivy license scan (.github/scripts/check-licenses.mjs).
import { existsSync, readdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const args = process.argv.slice(2)
const outIndex = args.indexOf('--output')
const output = outIndex >= 0 ? resolve(args[outIndex + 1]) : join(root, 'THIRD_PARTY_NOTICES.md')

const readJson = (file) => JSON.parse(readFileSync(file, 'utf8'))

/** Node's lookup: <ancestor>/node_modules/<name> for every ancestor of `fromDir`. */
function locate(name, fromDir) {
  let dir = fromDir
  for (;;) {
    const candidate = join(dir, 'node_modules', name, 'package.json')
    if (existsSync(candidate)) return realpathSync(dirname(candidate))
    const parent = dirname(dir)
    if (parent === dir) return undefined
    dir = parent
  }
}

function licenseOf(pkg) {
  if (typeof pkg.license === 'string') return pkg.license
  if (pkg.license && typeof pkg.license === 'object' && pkg.license.type) return pkg.license.type
  if (Array.isArray(pkg.licenses)) return pkg.licenses.map((l) => l.type ?? l).join(' OR ')
  return 'UNKNOWN'
}

function repositoryOf(pkg) {
  const repo = typeof pkg.repository === 'string' ? pkg.repository : pkg.repository?.url
  if (!repo) return pkg.homepage ?? ''
  return repo
    .replace(/^git\+/, '')
    .replace(/\.git$/, '')
    .replace(/^git:\/\//, 'https://')
    .replace(/^github:/, 'https://github.com/')
    .replace(/^(?!https?:)([\w.-]+\/[\w.-]+)$/, 'https://github.com/$1')
}

const LICENSE_FILE = /^(licen[cs]e|copying)(\.(md|txt|markdown))?$|^licen[cs]e[-_.]/i
const NOTICE_FILE = /^notice(\.(md|txt))?$/i

function filesIn(dir, pattern) {
  return readdirSync(dir)
    .filter((f) => pattern.test(f))
    .sort()
    .map((f) => readFileSync(join(dir, f), 'utf8').replace(/\r\n/g, '\n').trim())
}

// ---- walk the production tree ---------------------------------------------------------
const rootPkg = readJson(join(root, 'package.json'))
const packages = new Map() // "name@version" -> info
const queue = Object.keys(rootPkg.dependencies ?? {}).map((name) => ({ name, from: root, optional: false }))
const missing = []

while (queue.length) {
  const { name, from, optional } = queue.shift()
  const dir = locate(name, from)
  if (!dir) {
    if (!optional) missing.push(name)
    continue
  }
  const pkg = readJson(join(dir, 'package.json'))
  const id = `${pkg.name}@${pkg.version}`
  if (packages.has(id)) continue
  packages.set(id, {
    name: pkg.name,
    version: pkg.version,
    license: licenseOf(pkg),
    repository: repositoryOf(pkg),
    platformSpecific: Boolean(pkg.os || pkg.cpu),
    licenseTexts: filesIn(dir, LICENSE_FILE),
    notices: filesIn(dir, NOTICE_FILE)
  })
  for (const dep of Object.keys(pkg.dependencies ?? {})) queue.push({ name: dep, from: dir, optional: false })
  for (const dep of Object.keys(pkg.optionalDependencies ?? {})) queue.push({ name: dep, from: dir, optional: true })
  // Required peers are installed by whoever depends on this package; resolve them if present.
  for (const dep of Object.keys(pkg.peerDependencies ?? {}))
    if (!pkg.peerDependenciesMeta?.[dep]?.optional) queue.push({ name: dep, from: dir, optional: true })
}

if (missing.length) {
  console.error(`Not installed: ${[...new Set(missing)].join(', ')}. Run pnpm install --frozen-lockfile first.`)
  process.exit(1)
}

const sorted = [...packages.values()].sort((a, b) => a.name.localeCompare(b.name) || a.version.localeCompare(b.version))
const portable = sorted.filter((p) => !p.platformSpecific)
const platform = sorted.filter((p) => p.platformSpecific)

// ---- render ---------------------------------------------------------------------------
const esc = (s) => String(s).replace(/\|/g, '\\|')
const lines = []
lines.push('# Third-party notices', '')
lines.push(
  'nautilus-mcp is proprietary software. It includes or links the third-party components',
  'listed below, each under its own license. This file is generated by',
  '`node scripts/third-party-notices.mjs` from the installed production dependencies',
  '(`package.json` `dependencies`, resolved through `node_modules`); do not edit it by hand.',
  ''
)

lines.push('## Components shipped outside npm', '')
lines.push('| Component | License | How it is shipped |', '| --- | --- | --- |')
lines.push('| Node.js runtime and Debian packages of `gcr.io/distroless/nodejs22-debian13` | MIT (Node.js); various (Debian packages, incl. LGPL glibc) | Unmodified base image of the container; notices are in the image under `/usr/share/doc` |')
lines.push('| OpenBao (`quay.io/openbao/openbao`, optional subchart `openbao` from openbao-helm) | MPL-2.0 | Unmodified upstream image and chart |')
lines.push('| openbao-plugin-secp256k1 (our maintained fork of github.com/pelipas/vault-plugin-secp256k1, itself based on Kaleido\'s vault-plugin-secrets-ethsign) | Apache-2.0 (Go dependencies: MIT, BSD, ISC, Apache-2.0, MPL-2.0 unmodified; see the plugin\'s THIRD_PARTY_NOTICES.md) | Built from a reviewed commit; LICENSE and NOTICE are copied into the plugin image (`/plugin/`) |')
lines.push('| nginx (`nginxinc/nginx-unprivileged`, walt.id proxy) | BSD-2-Clause | Unmodified upstream image |')
lines.push('')
lines.push(
  'Not shipped, used over the network only: Keycloak (Apache-2.0), Nextcloud (AGPL-3.0),',
  'walt.id wallet-api (Apache-2.0), ocean-node (Apache-2.0), policy-server (GPL-3.0 with the',
  'OEC restriction / commercial). The compose development stack pulls some of them as',
  'unmodified upstream images for local testing only.',
  ''
)

lines.push(`## npm packages (${sorted.length})`, '')
lines.push('| Package | Version | License | Source |', '| --- | --- | --- | --- |')
for (const p of sorted) lines.push(`| ${esc(p.name)} | ${esc(p.version)} | ${esc(p.license)} | ${esc(p.repository)} |`)
lines.push('')

if (platform.length) {
  lines.push('Platform-specific packages (installed only on matching OS/CPU; their license texts',
    'are those of the package of the same family listed below):', '')
  for (const p of platform) lines.push(`- ${p.name}@${p.version} (${p.license})`)
  lines.push('')
}

const withNotice = portable.filter((p) => p.notices.length)
if (withNotice.length) {
  lines.push('## NOTICE files', '')
  for (const p of withNotice) {
    lines.push(`### ${p.name}@${p.version}`, '', '```text', ...p.notices.flatMap((n) => [n, '']), '```', '')
  }
}

// Identical license texts once, with the packages that carry them.
const texts = new Map()
for (const p of portable) {
  for (const text of p.licenseTexts) {
    const key = createHash('sha256').update(text).digest('hex')
    if (!texts.has(key)) texts.set(key, { text, users: [] })
    texts.get(key).users.push(`${p.name}@${p.version}`)
  }
}
const withoutText = portable.filter((p) => !p.licenseTexts.length)

lines.push('## License texts', '')
const groups = [...texts.values()].sort((a, b) => a.users[0].localeCompare(b.users[0]))
for (const g of groups) {
  lines.push(`### ${g.users.join(', ')}`, '', '```text', g.text, '```', '')
}
if (withoutText.length) {
  lines.push('### Packages without a license file', '',
    'These packages declare their license only in package.json; the standard text of that',
    'license applies.', '')
  for (const p of withoutText) lines.push(`- ${p.name}@${p.version}: ${p.license}`)
  lines.push('')
}

writeFileSync(output, lines.join('\n').replace(/\n{3,}/g, '\n\n'))
console.log(`Wrote ${output}: ${sorted.length} packages, ${groups.length} distinct license texts.`)
