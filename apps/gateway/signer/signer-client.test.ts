import assert from 'node:assert/strict'
import { it } from 'node:test'
import { type Provider, ZeroAddress } from 'ethers'
import { SignerClient } from './signer-client.js'

it('stops a transaction if the free compute deadline passes while obtaining a signer token', async () => {
  const controller = new AbortController()
  let signerCalls = 0
  const issuer = 'https://issuer.example'
  const client = new SignerClient({
    issuer, signerUrl: 'https://signer.example', chainId: 1, clientId: 'gateway', clientSecret: 'test',
    oidcFetch: async (url) => {
      if (String(url).endsWith('/token')) {
        controller.abort(new Error('worker deadline'))
        return Response.json({ access_token: 'test-token' })
      }
      return Response.json({ issuer, token_endpoint: issuer + '/token' })
    },
    signerFetch: async () => {
      signerCalls++
      throw new Error('unexpected signer request')
    }
  }, {} as Provider)
  client.setCallContext({ requestId: 'job', onBehalfOf: { sub: '1', username: 'test' }, signal: controller.signal })
  await assert.rejects(() => client.sendTransaction({ to: ZeroAddress }), /worker deadline/)
  assert.equal(signerCalls, 0)
})
