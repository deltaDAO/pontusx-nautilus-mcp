#!/usr/bin/env node
// License gate (G1). Reads a Trivy JSON report produced with `--scanners license
// --pkg-types library` and fails when a shipped package has a license outside the
// allowlist. SPDX expressions are evaluated: `A OR B` passes if one side passes, `A AND B`
// only if both pass. Unknown or missing licenses fail, so they get a human review.
//
//   node .github/scripts/check-licenses.mjs trivy-licenses.json
//
// Reviewed exceptions go into EXCEPTIONS below with the exact package@version and a reason.
import { readFileSync } from 'node:fs'

const ALLOWED = new Set([
  'MIT',
  'MIT-0',
  'Apache-2.0',
  'BSD-2-Clause',
  'BSD-3-Clause',
  'ISC',
  '0BSD',
  'MPL-2.0', // only when shipped unmodified (§ Licensing)
  'BlueOak-1.0.0',
  'CC0-1.0',
  'Unlicense',
  'Python-2.0' // argparse (PSF, permissive)
])

// Explicitly blocked families, reported with a clearer message than "not allowed".
const BLOCKED = [/^A?GPL/i, /^LGPL/i, /^SSPL/i, /^BUSL/i, /Commons-Clause/i, /-NC-/i, /^CC-BY-NC/i, /^OEC/i]

// package@version -> reason. Keep this list short and reviewed.
const EXCEPTIONS = new Map([])

// Trivy and package.json use some non-SPDX spellings.
const ALIASES = new Map([
  ['Apache 2.0', 'Apache-2.0'],
  ['Apache License 2.0', 'Apache-2.0'],
  ['Apache-2', 'Apache-2.0'],
  ['BSD', 'BSD-3-Clause'],
  ['BSD-3', 'BSD-3-Clause'],
  ['BSD-2', 'BSD-2-Clause'],
  ['MIT License', 'MIT'],
  ['MPL 2.0', 'MPL-2.0']
])

const normalise = (id) => ALIASES.get(id.trim()) ?? id.trim()

function evaluate(expression) {
  const expr = expression.replace(/[()]/g, ' ').trim()
  if (/\sOR\s/i.test(expr)) return expr.split(/\s+OR\s+/i).some(evaluate)
  if (/\sAND\s/i.test(expr)) return expr.split(/\s+AND\s+/i).every(evaluate)
  return ALLOWED.has(normalise(expr.replace(/\+$/, '')))
}

const file = process.argv[2]
if (!file) {
  console.error('usage: check-licenses.mjs <trivy-license-report.json>')
  process.exit(2)
}
const report = JSON.parse(readFileSync(file, 'utf8'))
// Our own package is proprietary (UNLICENSED) and not a third-party component.
const own = JSON.parse(readFileSync(new URL('../../package.json', import.meta.url), 'utf8')).name

const failures = []
let checked = 0
for (const result of report.Results ?? []) {
  for (const license of result.Licenses ?? []) {
    checked++
    const pkg = `${license.PkgName ?? '?'}${license.PkgVersion ? '@' + license.PkgVersion : ''}`
    if (license.PkgName === own || EXCEPTIONS.has(pkg)) continue
    const name = license.Name ?? 'UNKNOWN'
    if (evaluate(name)) continue
    const blocked = BLOCKED.some((re) => re.test(name))
    failures.push(`${blocked ? 'BLOCKED' : 'NOT ALLOWED'}  ${pkg}  ${name}  (${result.Target ?? ''})`)
  }
}

if (failures.length) {
  console.error(`License gate failed: ${failures.length} of ${checked} license findings are not on the allowlist.`)
  for (const line of failures.sort()) console.error(`  ${line}`)
  console.error('Allowed: ' + [...ALLOWED].join(', '))
  process.exit(1)
}
console.log(`License gate passed: ${checked} license findings, all on the allowlist.`)
