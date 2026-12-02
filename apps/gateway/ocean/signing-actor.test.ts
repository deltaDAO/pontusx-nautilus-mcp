import assert from 'node:assert/strict'
import { test } from 'node:test'
import { WalletApi2VcSigner } from '@deltadao/nautilus'
import type { GatewayConfig } from '../contracts.js'
import { NautilusService } from './nautilus.provider.js'

test('the cached signing wallet resolves the actor from the current call', t => {
  let sub: string | undefined
  let actor: (() => string | undefined | Promise<string | undefined>) | undefined
  t.mock.method(WalletApi2VcSigner, 'withAccessKey', (options: Parameters<typeof WalletApi2VcSigner.withAccessKey>[0]) => {
    assert.equal(typeof options.actor, 'function')
    if (typeof options.actor === 'function') actor = options.actor
    return {}
  })
  const signer = { currentCallContext: () => sub ? { onBehalfOf: { sub } } : undefined }
  const wallet = new NautilusService({ PONTUSX_WALLET_URL: 'https://wallet.example' } as GatewayConfig,
    signer as ConstructorParameters<typeof NautilusService>[1], undefined!, undefined!, undefined!)
  wallet.ddoSigner()
  assert.ok(actor)
  assert.equal(actor(), undefined)
  for (sub of ['2f1d6f2e-3c1b-4b9e-9a51-0c8f3f7d1e22', '55669988-1122-4455-8899-aabbccddeeff']) {
    assert.equal(actor(), sub)
  }
  sub = 'someone@example.org'
  assert.equal(actor(), undefined)
})
