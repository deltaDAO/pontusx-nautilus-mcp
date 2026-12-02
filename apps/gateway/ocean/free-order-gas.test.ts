import assert from 'node:assert/strict'
import { it } from 'node:test'
import { Interface } from 'ethers'
import { NautilusService } from './nautilus.provider.js'

function service(chainId: number, provider: object) {
  return new NautilusService({ CHAIN_ID: chainId } as never, { provider } as never, {} as never, {} as never, {} as never)
}

it('prices four input-order transactions at current native fee rates', async () => {
  const instance = service(1, { getFeeData: async () => ({ maxFeePerGas: null, gasPrice: 3n }) })
  assert.equal(await instance.estimateFreeOrderGas(), '3600000 wei (native currency)')
})

it('includes L1 data and operator fees in the OP Sepolia estimate', async () => {
  const oracle = new Interface([
    'function getL1FeeUpperBound(uint256) view returns (uint256)',
    'function getOperatorFee(uint256) view returns (uint256)'
  ])
  const instance = service(11155420, {
    getFeeData: async () => ({ maxFeePerGas: 2n, gasPrice: 1n }),
    call: async ({ to, data }: { to: string, data: string }) => {
      assert.equal(to.toLowerCase(), '0x420000000000000000000000000000000000000f')
      const method = oracle.parseTransaction({ data })!
      const dataFee = method.name === 'getL1FeeUpperBound'
      assert.equal(method.args[0], dataFee ? 2048n : 300_000n)
      return oracle.encodeFunctionResult(method.name, [dataFee ? 15n : 5n])
    }
  })
  assert.equal(await instance.estimateFreeOrderGas(), '0.00000000000240008 ETH')
})

it('refuses to quote free input orders when the network fee is unavailable', async () => {
  const instance = service(1, { getFeeData: async () => ({ maxFeePerGas: null, gasPrice: null }) })
  await assert.rejects(() => instance.estimateFreeOrderGas(), /no gas price/)
})
