import assert from 'node:assert/strict'
import { it } from 'node:test'
import type { Nautilus } from '@deltadao/nautilus'
import type { AssetV5 } from '@oceanprotocol/ddo-js'
import { challengeFor } from '../integrations/waltid/test-fixtures.js'
import { quoteAccessProviderFee } from './ocean-helpers.js'

function fixture(gated: boolean, verified = true) {
  const { consumerAddress, serviceId, node, asset, sessionId, redirectUri, verifierHost } = challengeFor()
  const events: string[] = []
  const serviceNode = {
    nodeUri: node.nodeUri,
    policySessionAddress: (address: string) => address,
    getSsiCapabilities: async () => ({ enabled: true, verifierPublicHost: verifierHost }),
    ssiInitiate: async () => ({ required: true, sessionId, consumerAddress, requestUri: redirectUri }),
    ssiStatus: async () => ({ status: verified ? 'verified' : 'failed', results: [] }),
    initialize: async (did: string, id: string, options: unknown) => {
      events.push('initialize')
      assert.equal(did, asset.id)
      assert.equal(id, serviceId)
      assert.deepEqual(options, gated ? { consumerAddress, policyServer: { sessionId } } : { consumerAddress })
      return {}
    }
  }
  const nautilus = {
    getSigner: () => ({ getAddress: async () => consumerAddress }),
    getNodeClient: () => ({ forEndpoint: (endpoint: string) => {
      assert.equal(endpoint, node.nodeUri)
      return serviceNode
    } })
  } as unknown as Nautilus
  const ddo = {
    version: '5.0.0', id: asset.id, credentialSubject: {
      services: [{ id: serviceId }],
      ...(gated ? { credentials: { allow: [{ type: 'SSIpolicyV2', values: [] }] } } : {})
    }
  } as unknown as AssetV5
  const provider = {
    credentialProvider: () => ({ present: async () => { events.push('present') } }),
    paymentToken: async (): Promise<never> => assert.fail('unexpected token lookup for a zero fee')
  }
  return { events, quote: () => quoteAccessProviderFee(provider, nautilus, ddo, { serviceId, serviceEndpoint: node.nodeUri }) }
}

it('presents before quoting and includes the verified native SSI session', async () => {
  const { quote, events } = fixture(true)
  assert.equal(await quote(), 0n)
  assert.deepEqual(events, ['present', 'initialize'])
})

it('stops before requesting a quote when the verifier refuses the presentation', async () => {
  const { quote, events } = fixture(true, false)
  await assert.rejects(quote, { name: 'PolicyDeniedError' })
  assert.deepEqual(events, ['present'])
})

it('quotes an ungated service without presenting or sending a session', async () => {
  const { quote, events } = fixture(false)
  assert.equal(await quote(), 0n)
  assert.deepEqual(events, ['initialize'])
})
