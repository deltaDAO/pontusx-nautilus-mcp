import assert from 'node:assert/strict'
import { mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { loadPolicy } from '../../apps/signer/policy-loader.js'
import { ADDR, calldata, fakeChain, testPolicy, testPolicyConfig } from '../../apps/signer/test-support.js'
import {
  bookSpend,
  compilePolicy,
  currentSpend,
  DEFAULT_FUNCTIONS,
  emptySpendState,
  evaluateTransaction,
  type PolicyDecision,
  type ProposedTx,
  type SpendState
} from './index.js'

const SEPOLIA = 11155111
const policy = testPolicy()
const gas = 1_000_000n

const evaluate = (tx: Partial<ProposedTx>, state: SpendState = emptySpendState()) =>
  evaluateTransaction(policy, { maxGasCost: gas, ...tx }, fakeChain, state)

function assertDenied(decision: PolicyDecision, pattern: RegExp) {
  assert.equal(decision.allowed, false)
  if (!decision.allowed) assert.match(decision.reason, pattern)
}

describe('compilePolicy', () => {
  it('compiles the defaults for Sepolia from the Ocean address book', () => {
    const config = loadPolicy(SEPOLIA)
    const compiled = compilePolicy(config)
    assert.match(config.factory, /^0x[0-9a-fA-F]{40}$/)
    assert.ok(config.fixedRateExchanges.length > 0)
    assert.ok(config.escrows.length > 0)
    assert.equal(compiled.fixed.get(config.factory), 'factory')
    for (const [kind, names] of Object.entries(DEFAULT_FUNCTIONS)) {
      const compiledNames = new Set(compiled.selectors[kind as keyof typeof DEFAULT_FUNCTIONS].values())
      for (const name of names) assert.ok(compiledNames.has(name), `${kind}.${name}`)
    }
    // Caps default to zero: nothing is allowed until the operator sets them.
    assert.equal(config.maxTransactionsPerDay, 0)
  })

  it('refuses a function name that is not in the ABI', () => {
    assert.throws(
      () => compilePolicy(testPolicyConfig({ functions: { ...DEFAULT_FUNCTIONS, dispenser: ['dispenseAll'] } })),
      /no function dispenseAll in the dispenser ABI/
    )
  })

  it('refuses a chain without an ERC721Factory and applies POLICY_FILE overrides', () => {
    assert.throws(() => loadPolicy(999_999_999), /no ERC721Factory/)
    const dir = mkdtempSync(join(tmpdir(), 'policy-'))
    const file = join(dir, 'policy.json')
    writeFileSync(file, JSON.stringify({ maxTransactionsPerDay: 7, functions: { dispenser: ['dispense'] } }))
    const config = loadPolicy(SEPOLIA, file)
    assert.equal(config.maxTransactionsPerDay, 7)
    assert.deepEqual(config.functions.dispenser, ['dispense'])
    assert.deepEqual(config.functions.factory, DEFAULT_FUNCTIONS.factory)
  })
})

describe('evaluateTransaction', () => {
  it('allows a factory publish and books its spend', async () => {
    const decision = await evaluate({ to: ADDR.factory, data: calldata(policy, 'factory', 'createNftWithErc20') })
    assert.equal(decision.allowed, true)
    if (decision.allowed) {
      assert.equal(decision.kind, 'factory')
      assert.equal(decision.fn, 'createNftWithErc20')
      assert.deepEqual(decision.book, { nativeValue: 0n, gasCost: gas })
    }
  })

  it('allows metadata calls on a factory NFT and orders on a factory datatoken', async () => {
    const meta = await evaluate({ to: ADDR.nft, data: calldata(policy, 'nft', 'setMetaData') })
    assert.equal(meta.allowed, true)
    const order = await evaluate({ to: ADDR.datatoken, data: calldata(policy, 'datatoken', 'startOrder') })
    assert.equal(order.allowed, true)
  })

  it('denies an unknown contract', async () => {
    assertDenied(await evaluate({ to: ADDR.stranger, data: calldata(policy, 'factory', 'createNftWithErc20') }), /not a recognised Ocean contract/)
  })

  it('denies disallowed selectors on an NFT', async () => {
    const transfer = calldata(policy, 'nft', 'transferFrom', [ADDR.nft, ADDR.stranger, 1n])
    assertDenied(await evaluate({ to: ADDR.nft, data: transfer }), /not allowed on a nft contract/)
    assertDenied(await evaluate({ to: ADDR.nft, data: calldata(policy, 'nft', 'executeCall') }), /not allowed on a nft/)
    assertDenied(await evaluate({ to: ADDR.nft, data: calldata(policy, 'nft', 'addManager') }), /not allowed on a nft/)
  })

  it('denies a datatoken transfer', async () => {
    const transfer = calldata(policy, 'datatoken', 'transfer', [ADDR.stranger, 1n])
    assertDenied(await evaluate({ to: ADDR.datatoken, data: transfer }), /not allowed on a datatoken/)
  })

  it('allows approve only to recognised spenders', async () => {
    const approve = (spender: string, amount = 10n) => calldata(policy, 'paymentToken', 'approve', [spender, amount])
    assertDenied(await evaluate({ to: ADDR.ocean, data: approve(ADDR.stranger) }), /approve to .* is not allowed/)
    assertDenied(await evaluate({ to: ADDR.ocean, data: approve(ADDR.nft) }), /approve to .* is not allowed/)
    assertDenied(await evaluate({ to: ADDR.ocean, data: approve(ADDR.ocean) }), /approve to .* is not allowed/)
    const ok = await evaluate({ to: ADDR.ocean, data: approve(ADDR.fre, 10n) })
    assert.equal(ok.allowed, true)
    if (ok.allowed) assert.deepEqual(ok.book.token, { address: ADDR.ocean, amount: 10n })
    // A datatoken approve is checked for the spender too.
    const dt = calldata(policy, 'datatoken', 'approve', [ADDR.stranger, 1n])
    assertDenied(await evaluate({ to: ADDR.datatoken, data: dt }), /approve to .* is not allowed/)
  })

  it('caps the daily token approval', async () => {
    const approve = (amount: bigint) => calldata(policy, 'paymentToken', 'approve', [ADDR.escrow, amount])
    const state = emptySpendState()
    state.tokenApprovals.set(ADDR.ocean, 900n)
    assertDenied(await evaluate({ to: ADDR.ocean, data: approve(101n) }, state), /exceeds the daily cap/)
    assert.equal((await evaluate({ to: ADDR.ocean, data: approve(100n) }, state)).allowed, true)
    // A payment token without a configured cap is not approvable at all.
    const uncapped = testPolicy({ maxTokenApprovalPerDay: {} })
    const decision = await evaluateTransaction(uncapped, { to: ADDR.ocean, data: approve(1n), maxGasCost: 0n }, fakeChain, emptySpendState())
    assertDenied(decision, /no daily approval cap/)
  })

  it('caps native value per transaction and per day', async () => {
    const data = calldata(policy, 'factory', 'createNftWithErc20')
    assertDenied(await evaluate({ to: ADDR.factory, data, value: 101n }), /per-transaction cap/)
    const state = emptySpendState()
    state.nativeValue = 100n
    assertDenied(await evaluate({ to: ADDR.factory, data, value: 51n }, state), /daily cap/)
    assert.equal((await evaluate({ to: ADDR.factory, data, value: 50n }, state)).allowed, true)
  })

  it('enforces the daily gas budget', async () => {
    const state = emptySpendState()
    state.gasCost = 10n ** 18n - gas + 1n
    assertDenied(await evaluate({ to: ADDR.factory, data: calldata(policy, 'factory', 'createNftWithErc20') }, state), /gas budget/)
  })

  it('enforces the daily transaction count', async () => {
    const state = emptySpendState()
    state.transactions = 50
    assertDenied(await evaluate({ to: ADDR.factory, data: calldata(policy, 'factory', 'createNftWithErc20') }, state), /daily transaction limit/)
  })

  it('denies contract creation, plain transfers and bad addresses', async () => {
    assertDenied(await evaluate({ to: undefined, data: '0x6080' }), /contract creation/)
    assertDenied(await evaluate({ to: ADDR.factory, data: '0x' }), /without a function selector/)
    assertDenied(await evaluate({ to: ADDR.factory }), /without a function selector/)
    assertDenied(await evaluate({ to: '0x1234', data: '0x12345678' }), /invalid destination/)
  })
})

describe('spend state', () => {
  it('books spend within a UTC day', () => {
    const now = new Date('2026-10-29T12:00:00Z')
    let state = emptySpendState(now)
    state = bookSpend(state, { nativeValue: 5n, gasCost: 7n, token: { address: ADDR.ocean, amount: 3n } }, now)
    state = bookSpend(state, { nativeValue: 1n, gasCost: 1n, token: { address: ADDR.ocean, amount: 2n } }, now)
    assert.equal(state.transactions, 2)
    assert.equal(state.nativeValue, 6n)
    assert.equal(state.gasCost, 8n)
    assert.equal(state.tokenApprovals.get(ADDR.ocean), 5n)
  })

  it('rolls over at UTC midnight', () => {
    const before = new Date('2026-10-29T23:59:59Z')
    const after = new Date('2026-10-30T00:00:01Z')
    const state = bookSpend(emptySpendState(before), { nativeValue: 5n, gasCost: 7n }, before)
    assert.equal(currentSpend(state, before), state)
    const next = currentSpend(state, after)
    assert.equal(next.day, '2026-10-30')
    assert.equal(next.transactions, 0)
    assert.equal(next.nativeValue, 0n)
    const booked = bookSpend(state, { nativeValue: 1n, gasCost: 1n }, after)
    assert.equal(booked.day, '2026-10-30')
    assert.equal(booked.transactions, 1)
  })

  it('a full day of transactions is allowed again the next day', async () => {
    const yesterday = emptySpendState(new Date('2026-10-28T10:00:00Z'))
    yesterday.transactions = 50
    const data = calldata(policy, 'factory', 'createNftWithErc20')
    assertDenied(await evaluate({ to: ADDR.factory, data }, yesterday), /daily transaction limit/)
    const today = currentSpend(yesterday, new Date('2026-10-29T00:00:00Z'))
    assert.equal((await evaluate({ to: ADDR.factory, data }, today)).allowed, true)
  })
})

describe('escrow payees', () => {
  const node = ADDR.dispenser
  const V1 = 'authorize(address,address,uint256,uint256,uint256)'
  const V2 = 'authorize(address,address,uint256,uint256,uint256,uint256)'
  const authorize = (payee: string) => calldata(policy, 'escrow', V2, [ADDR.ocean, payee, 100n, 3600n, 1n, 0n])
  const run = (config: ReturnType<typeof testPolicy>, data: string) =>
    evaluateTransaction(config, { to: ADDR.escrow, data, maxGasCost: gas }, fakeChain, emptySpendState())

  it('refuses authorize when no payee is configured', async () => {
    assertDenied(await evaluate({ to: ADDR.escrow, data: authorize(node) }), /not in escrowPayees/)
  })

  it('allows a configured payee and refuses any other', async () => {
    const withPayee = testPolicy({ escrowPayees: [node] })
    assert.equal((await run(withPayee, authorize(node))).allowed, true)
    assertDenied(await run(withPayee, authorize(ADDR.stranger)), /not in escrowPayees/)
  })

  it('checks the payee of an Escrow v1 authorize (contracts 2.x, Pontus-X)', async () => {
    const withPayee = testPolicy({ escrowPayees: [node] })
    const v1 = (payee: string) => calldata(withPayee, 'escrow', V1, [ADDR.ocean, payee, 100n, 3600n, 1n])
    assert.notEqual(v1(node).slice(0, 10), authorize(node).slice(0, 10))
    const allowed = await run(withPayee, v1(node))
    assert.equal(allowed.allowed, true)
    if (allowed.allowed) assert.equal(allowed.fn, 'authorize')
    assertDenied(await run(withPayee, v1(ADDR.stranger)), /not in escrowPayees/)
  })

  it('checks every payee of authorizeMultiple, v1 and v2', async () => {
    const withPayee = testPolicy({ escrowPayees: [node] })
    const multiple = (version: 1 | 2, payees: string[]) => {
      const args: unknown[] = [payees.map(() => ADDR.ocean), payees, payees.map(() => 1n), payees.map(() => 60n), payees.map(() => 1n)]
      if (version === 2) args.push(payees.map(() => 0n))
      const types = Array(version === 2 ? 6 : 5).fill(0).map((_, i) => (i < 2 ? 'address[]' : 'uint256[]'))
      return calldata(withPayee, 'escrow', `authorizeMultiple(${types.join(',')})`, args)
    }
    for (const version of [1, 2] as const) {
      assert.equal((await run(withPayee, multiple(version, [node]))).allowed, true)
      assertDenied(await run(withPayee, multiple(version, [node, ADDR.stranger])), /not in escrowPayees/)
    }
  })
})

describe('OP Sepolia defaults', () => {
  it('recognises devEURAU as a payment token', () => {
    const config = loadPolicy(11155420)
    assert.ok(config.paymentTokens.includes('0xD35141583f374d401fee1BFdDc35910E1D33a588'))
    compilePolicy(config)
  })

  it('knows the redeployed Escrow v2 contracts that ocean.js 10 uses', () => {
    const config = loadPolicy(11155420)
    assert.ok(config.escrows.includes('0x8bA04715B1b210f710426b21A29887EEd4EA6751'), 'Escrow v2')
    assert.ok(config.escrows.includes('0x1706DF1f2d93558D1d77bEd49ccdB8B88fAfC306'), 'EnterpriseEscrow v2')
    // pontusx-node (contracts 2.x) still quotes the v1 EnterpriseEscrow.
    assert.ok(config.escrows.includes('0xfa48673a7C36A2A768f89AC1ee8C355D5c367B02'), 'EnterpriseEscrow v1')
    assert.equal(compilePolicy(config).fixed.get('0xfa48673a7C36A2A768f89AC1ee8C355D5c367B02'), 'escrow')
  })
})
