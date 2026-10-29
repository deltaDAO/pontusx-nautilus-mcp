// Writes the walt.id wallet-api configuration for the compose dev stack into a volume.
// The ktor-authnz signing key is generated here at first start, so no key is committed.
//   node init.mjs <static config dir> <target dir>
import { copyFileSync, existsSync, readdirSync, writeFileSync } from 'node:fs'
import { generateKeyPairSync } from 'node:crypto'
import { join } from 'node:path'

const [source, target] = process.argv.slice(2)
for (const file of readdirSync(source)) copyFileSync(join(source, file), join(target, file))

const authnz = join(target, 'ktor-authnz.conf')
if (!existsSync(authnz)) {
  const { privateKey } = generateKeyPairSync('ed25519')
  const jwk = { ...privateKey.export({ format: 'jwk' }), use: 'sig', alg: 'EdDSA' }
  const key = JSON.stringify({ type: 'jwk', jwk })
  writeFileSync(
    authnz,
    [
      'requireHttps = false',
      `signingKey = ${key}`,
      `verificationKey = ${key}`,
      'pepper = "' + crypto.randomUUID() + '"',
      'hashAlgorithm = ARGON2',
      'authFlow = {',
      '    method: web3',
      '    expiration: "7d"',
      '    ok: true',
      '}',
      'cookieDomain = null',
      ''
    ].join('\n'),
    { mode: 0o644 }
  )
  console.log('waltid-init: generated a new ktor-authnz signing key')
}
console.log('waltid-init: configuration ready')
