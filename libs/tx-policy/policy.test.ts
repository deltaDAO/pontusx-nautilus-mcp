import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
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
    // A retired escrow takes no deposit.
    assertDenied(await evaluate({ to: ADDR.ocean, data: approve(ADDR.retiredEscrow) }), /approve to retired escrow/)
    assert.equal((await evaluate({ to: ADDR.ocean, data: approve(ADDR.legacyEscrow) })).allowed, true)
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

describe('escrow authorisations', () => {
  const node = ADDR.dispenser
  const V1 = 'authorize(address,address,uint256,uint256,uint256)'
  const V2 = 'authorize(address,address,uint256,uint256,uint256,uint256)'
  const V1_MULTI = 'authorizeMultiple(address[],address[],uint256[],uint256[],uint256[])'
  const V2_MULTI = 'authorizeMultiple(address[],address[],uint256[],uint256[],uint256[],uint256[])'
  const now = new Date('2026-12-02T12:00:00Z')
  const nowSeconds = BigInt(Math.floor(now.getTime() / 1000))
  const withPayee = testPolicy({ escrowPayees: [node] })

  interface Grant {
    token?: string
    payee?: string
    amount?: bigint
    seconds?: bigint
    counts?: bigint
    expiry?: bigint
  }
  // What nautilus 2.0.0-beta.4 sends for a first job: the quoted amount, the node's
  // minLockSeconds (1 h job + 1 h claim timeout), one lock, and expiry 0 on v2.
  const nautilusJob: Required<Grant> = { token: ADDR.ocean, payee: node, amount: 100n, seconds: 7200n, counts: 1n, expiry: 0n }
  const args = (g: Grant, version: 1 | 2) => {
    const full = { ...nautilusJob, ...g }
    const list: unknown[] = [full.token, full.payee, full.amount, full.seconds, full.counts]
    if (version === 2) list.push(full.expiry)
    return list
  }
  const single = (version: 1 | 2, g: Grant = {}, policy = withPayee) => calldata(policy, 'escrow', version === 1 ? V1 : V2, args(g, version))
  const multiple = (version: 1 | 2, grants: Grant[], policy = withPayee) => {
    const rows = grants.map((g) => args(g, version))
    const columns = rows[0].map((_, i) => rows.map((row) => row[i]))
    return calldata(policy, 'escrow', version === 1 ? V1_MULTI : V2_MULTI, columns)
  }
  const run = (data: string, to: string, policy = withPayee) =>
    evaluateTransaction(policy, { to, data, maxGasCost: gas }, fakeChain, emptySpendState(), now)
  const on = (version: 1 | 2) => (version === 1 ? ADDR.legacyEscrow : ADDR.escrow)
  const allowed = async (data: string, to: string, policy = withPayee) => {
    const decision = await run(data, to, policy)
    assert.equal(decision.allowed, true, decision.allowed ? '' : decision.reason)
  }

  it('allows a nautilus-shaped authorize on v1 and v2', async () => {
    await allowed(single(1), ADDR.legacyEscrow)
    await allowed(single(2), ADDR.escrow)
    // A renewal: more locks open, an expiring v2 grant moved to now + lock time + 120 s.
    await allowed(single(1, { amount: 1000n, counts: 5n }), ADDR.legacyEscrow)
    await allowed(single(2, { expiry: nowSeconds + 7200n + 120n }), ADDR.escrow)
    // The longest job the gateway allows (7 days) plus the node's 1 h claim timeout.
    await allowed(single(2, { seconds: 7n * 24n * 3600n + 3600n }), ADDR.escrow)
  })

  it('refuses authorize when no payee is configured, and any other payee', async () => {
    assertDenied(await run(single(2, {}, policy), ADDR.escrow, policy), /not in escrowPayees/)
    assertDenied(await run(single(2, { payee: ADDR.stranger }), ADDR.escrow), /not in escrowPayees/)
    assertDenied(await run(single(1, { payee: ADDR.stranger }), ADDR.legacyEscrow), /not in escrowPayees/)
  })

  for (const version of [1, 2] as const) {
    describe(`Escrow v${version}`, () => {
      it('refuses a token that is not a payment token', async () => {
        assertDenied(await run(single(version, { token: ADDR.stranger }), on(version)), /token .* is not in paymentTokens/)
      })

      it('caps maxLockedAmount per token (default: the daily approval cap)', async () => {
        await allowed(single(version, { amount: 1000n }), on(version))
        assertDenied(await run(single(version, { amount: 1001n }), on(version)), /maxLockedAmount 1001 exceeds the cap of 1000/)
        assertDenied(await run(single(version, { amount: 2n ** 256n - 1n }), on(version)), /maxLockedAmount/)
        const tight = testPolicy({ escrowPayees: [node], escrowMaxLockedAmount: { [ADDR.ocean.toLowerCase()]: '50' } })
        assertDenied(await run(single(version, {}, tight), on(version), tight), /exceeds the cap of 50/)
        const uncapped = testPolicy({ escrowPayees: [node], maxTokenApprovalPerDay: {} })
        assertDenied(await run(single(version, {}, uncapped), on(version), uncapped), /exceeds the cap of 0/)
      })

      it('caps maxLockSeconds and maxLockCounts', async () => {
        assertDenied(await run(single(version, { seconds: 8n * 24n * 3600n + 1n }), on(version)), /maxLockSeconds .* exceeds/)
        assertDenied(await run(single(version, { counts: 21n }), on(version)), /maxLockCounts 21 exceeds the cap of 20/)
        await allowed(single(version, { counts: 20n }), on(version))
        const tight = testPolicy({ escrowPayees: [node], escrowMaxLockSeconds: 3600, escrowMaxLockCounts: 1 })
        assertDenied(await run(single(version, {}, tight), on(version), tight), /maxLockSeconds 7200 exceeds the cap of 3600/)
        assertDenied(await run(single(version, { seconds: 60n, counts: 2n }, tight), on(version), tight), /maxLockCounts/)
      })

      it('checks every element of authorizeMultiple', async () => {
        await allowed(multiple(version, [{}, { amount: 5n }]), on(version))
        assertDenied(await run(multiple(version, [{}, { payee: ADDR.stranger }]), on(version)), /not in escrowPayees/)
        assertDenied(await run(multiple(version, [{}, { token: ADDR.stranger }]), on(version)), /not in paymentTokens/)
        assertDenied(await run(multiple(version, [{}, { amount: 1001n }]), on(version)), /maxLockedAmount/)
        assertDenied(await run(multiple(version, [{ counts: 100n }, {}]), on(version)), /maxLockCounts/)
      })

      it('refuses authorizeMultiple with arrays of different lengths', async () => {
        const columns = args({}, version).map((value) => [value])
        columns[1] = [node, node]
        const data = calldata(withPayee, 'escrow', version === 1 ? V1_MULTI : V2_MULTI, columns)
        assertDenied(await run(data, on(version)), /malformed authorizeMultiple/)
      })

      it('always allows revoking (all limits 0), for any payee and token', async () => {
        const revoke = { token: ADDR.stranger, payee: ADDR.stranger, amount: 0n, seconds: 0n, counts: 0n }
        await allowed(single(version, revoke), on(version))
        await allowed(multiple(version, [revoke, {}]), on(version))
        const noPayees = testPolicy()
        await allowed(single(version, revoke, noPayees), on(version), noPayees)
      })

      it(`refuses the v${version === 1 ? 2 : 1} authorize on a v${version} escrow`, async () => {
        const other = version === 1 ? 2 : 1
        assertDenied(await run(single(other), on(version)), new RegExp(`is Escrow v${version}: the v${other} authorize`))
        assertDenied(await run(multiple(other, [{}]), on(version)), new RegExp(`the v${other} authorizeMultiple`))
      })
    })
  }

  it('bounds the v2 expiry; expiry 0 only unless escrowRequireExpiry', async () => {
    const latest = nowSeconds + 9n * 24n * 3600n
    await allowed(single(2, { expiry: latest }), ADDR.escrow)
    assertDenied(await run(single(2, { expiry: latest + 1n }), ADDR.escrow), /expiryTimestamp .* is later than/)
    assertDenied(await run(multiple(2, [{}, { expiry: 2n ** 64n }]), ADDR.escrow), /expiryTimestamp/)
    const strict = testPolicy({ escrowPayees: [node], escrowRequireExpiry: true, escrowMaxExpirySeconds: 3600 })
    assertDenied(await run(single(2, {}, strict), ADDR.escrow, strict), /without expiry/)
    await allowed(single(2, { expiry: nowSeconds + 3600n }, strict), ADDR.escrow, strict)
    assertDenied(await run(single(2, { expiry: nowSeconds + 3601n }, strict), ADDR.escrow, strict), /later than/)
    // Revoking is still allowed with expiry 0.
    await allowed(single(2, { amount: 0n, seconds: 0n, counts: 0n }, strict), ADDR.escrow, strict)
  })

  it('allows deposits only in payment tokens', async () => {
    for (const to of [ADDR.escrow, ADDR.legacyEscrow]) {
      await allowed(calldata(withPayee, 'escrow', 'deposit', [ADDR.ocean, 100n]), to)
      assertDenied(await run(calldata(withPayee, 'escrow', 'deposit', [ADDR.stranger, 100n]), to), /deposit token .* not in paymentTokens/)
      await allowed(calldata(withPayee, 'escrow', 'depositMultiple', [[ADDR.ocean], [1n]]), to)
      assertDenied(
        await run(calldata(withPayee, 'escrow', 'depositMultiple', [[ADDR.ocean, ADDR.stranger], [1n, 1n]]), to),
        /deposit token .* not in paymentTokens/
      )
    }
  })

  it('allows only withdraw and revoking on a retired escrow', async () => {
    const to = ADDR.retiredEscrow
    await allowed(calldata(withPayee, 'escrow', 'withdraw', [[ADDR.ocean, ADDR.stranger], [1n, 2n]]), to)
    for (const version of [1, 2] as const) {
      await allowed(single(version, { payee: ADDR.stranger, amount: 0n, seconds: 0n, counts: 0n }), to)
      await allowed(multiple(version, [{ amount: 0n, seconds: 0n, counts: 0n }]), to)
      assertDenied(await run(single(version), to), /is retired: only revoking/)
      assertDenied(await run(multiple(version, [{ amount: 0n, seconds: 0n, counts: 0n }, {}]), to), /is retired/)
    }
    assertDenied(await run(calldata(withPayee, 'escrow', 'deposit', [ADDR.ocean, 1n]), to), /is retired: only withdraw/)
  })

  it('refuses an escrow listed under both generations', () => {
    assert.throws(() => testPolicy({ legacyEscrows: [ADDR.escrow] }), /listed as both v2 and v1/)
  })

  it('gives explicit retirements precedence over both active generations', () => {
    const policy = testPolicy({ retiredEscrows: [ADDR.escrow, ADDR.legacyEscrow] })
    for (const escrow of [ADDR.escrow, ADDR.legacyEscrow]) assert.equal(policy.escrowGenerations.get(escrow), 'retired')
  })
})

describe('default escrows', () => {
  const OP_SEPOLIA_V2 = ['0x8bA04715B1b210f710426b21A29887EEd4EA6751', '0x1706DF1f2d93558D1d77bEd49ccdB8B88fAfC306']
  const OP_SEPOLIA_V1 = ['0x7842Fa3B2d87Ff1cd52C4152382f7C4B3406E5A6', '0xfa48673a7C36A2A768f89AC1ee8C355D5c367B02']

  it('recognises devEURAU as a payment token on OP Sepolia', () => {
    const config = loadPolicy(11155420)
    assert.ok(config.paymentTokens.includes('0xD35141583f374d401fee1BFdDc35910E1D33a588'))
    compilePolicy(config)
  })

  it('allows funding only the enterprise v1 and v2 escrows with the Compose policy', async () => {
    const config = loadPolicy(11155420, 'deploy/compose/policy.dev.json')
    assert.deepEqual(config.escrows, [OP_SEPOLIA_V2[1]])
    assert.deepEqual(config.legacyEscrows, [OP_SEPOLIA_V1[1]])
    assert.deepEqual(new Set(config.retiredEscrows), new Set([OP_SEPOLIA_V1[0], OP_SEPOLIA_V2[0]]))
    const compiled = compilePolicy(config)
    const token = '0xD35141583f374d401fee1BFdDc35910E1D33a588'
    for (const [plain, enterprise] of [OP_SEPOLIA_V1, OP_SEPOLIA_V2]) {
      for (const [escrow, permitted] of [[plain, false], [enterprise, true]] as const) {
        const approve = { to: token, data: calldata(compiled, 'paymentToken', 'approve', [escrow, 1n]) }
        const deposit = { to: escrow, data: calldata(compiled, 'escrow', 'deposit', [token, 1n]) }
        for (const tx of [approve, deposit]) {
          const decision = await evaluateTransaction(compiled, { ...tx, maxGasCost: gas }, fakeChain, emptySpendState())
          assert.equal(decision.allowed, permitted)
        }
      }
    }
  })

  it('removes explicitly retired escrows from funding and refuses to pin them', (t) => {
    const dir = mkdtempSync(join(tmpdir(), 'policy-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const file = join(dir, 'policy.json')
    for (const escrow of [OP_SEPOLIA_V1[1], OP_SEPOLIA_V2[1]]) {
      writeFileSync(file, JSON.stringify({ retiredEscrows: [escrow.toLowerCase()] }))
      const config = loadPolicy(11155420, file)
      assert.deepEqual(config.legacyEscrows, escrow === OP_SEPOLIA_V1[1] ? [] : [OP_SEPOLIA_V1[1]])
      assert.deepEqual(config.escrows, escrow === OP_SEPOLIA_V2[1] ? [] : [OP_SEPOLIA_V2[1]])
      assert.ok(config.retiredEscrows?.includes(escrow))
      assert.throws(() => loadPolicy(11155420, file, escrow), /ESCROW_ADDRESS .* is retired in POLICY_FILE/)
    }
  })

  it('enforces the pin after merging escrow lists from POLICY_FILE', (t) => {
    const dir = mkdtempSync(join(tmpdir(), 'policy-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const file = join(dir, 'policy.json')
    writeFileSync(file, JSON.stringify({ legacyEscrows: OP_SEPOLIA_V1, escrows: [ADDR.stranger], retiredEscrows: [] }))
    const config = loadPolicy(11155420, file, OP_SEPOLIA_V1[1])
    assert.deepEqual(config.escrows, [])
    assert.deepEqual(config.legacyEscrows, [OP_SEPOLIA_V1[1]])
    assert.deepEqual(new Set(config.retiredEscrows), new Set([...OP_SEPOLIA_V2, OP_SEPOLIA_V1[0], ADDR.stranger]))
  })

  it('uses the escrow in ADDRESS_FILE without adding a legacy fallback', (t) => {
    const dir = mkdtempSync(join(tmpdir(), 'policy-'))
    const saved = process.env.ADDRESS_FILE
    t.after(() => {
      if (saved === undefined) delete process.env.ADDRESS_FILE
      else process.env.ADDRESS_FILE = saved
      rmSync(dir, { recursive: true, force: true })
    })
    process.env.ADDRESS_FILE = join(dir, 'addresses.json')
    writeFileSync(process.env.ADDRESS_FILE, JSON.stringify({ custom: { chainId: 11155420, Escrow: ADDR.stranger } }))
    const unclassified = loadPolicy(11155420)
    assert.deepEqual(unclassified.escrows, [])
    assert.deepEqual(unclassified.legacyEscrows, [])
    const file = join(dir, 'policy.json')
    writeFileSync(file, JSON.stringify({ escrows: [ADDR.stranger, ...OP_SEPOLIA_V2] }))
    const config = loadPolicy(11155420, file)
    assert.deepEqual(config.escrows, [ADDR.stranger])
    assert.deepEqual(config.legacyEscrows, [])
    assert.deepEqual(new Set(config.retiredEscrows), new Set([...OP_SEPOLIA_V1, ...OP_SEPOLIA_V2]))
  })

  it('pins ESCROW_ADDRESS and retires the other escrows', () => {
    const v1 = loadPolicy(11155420, undefined, OP_SEPOLIA_V1[1].toLowerCase())
    assert.deepEqual(v1.escrows, [])
    assert.deepEqual(v1.legacyEscrows, [OP_SEPOLIA_V1[1]])
    assert.deepEqual(new Set(v1.retiredEscrows), new Set([...OP_SEPOLIA_V2, OP_SEPOLIA_V1[0]]))
    const v2 = loadPolicy(11155420, undefined, OP_SEPOLIA_V2[0])
    assert.deepEqual(v2.escrows, [OP_SEPOLIA_V2[0]])
    assert.deepEqual(v2.legacyEscrows, [])
    assert.equal(v2.retiredEscrows?.length, 3)
  })

  it('refuses an unknown ESCROW_ADDRESS unless POLICY_FILE lists it', () => {
    assert.throws(() => loadPolicy(11155420, undefined, ADDR.stranger), /ESCROW_ADDRESS .* is not a known escrow of chain 11155420/)
    const dir = mkdtempSync(join(tmpdir(), 'policy-'))
    const file = join(dir, 'policy.json')
    writeFileSync(file, JSON.stringify({ legacyEscrows: [ADDR.stranger] }))
    const config = loadPolicy(11155420, file, ADDR.stranger)
    assert.deepEqual(config.escrows, [])
    assert.deepEqual(config.legacyEscrows, [ADDR.stranger])
    assert.equal(config.retiredEscrows?.length, 4)
  })

  it('retires the contracts 2.10.0 escrows that 3.2 replaced, except the v1 one nautilus funds', () => {
    const cases: Record<number, { retired: string[]; v1?: string[] }> = {
      1: { retired: ['0x10E71722c34B16440D6889287F3Ed77A74f809BE'], v1: ['0x3dE5029154256aC90E483f7a4068388F90f3e940'] },
      10: { retired: ['0xA4E108a4fa07C931cFe4bF2c1c6f9C1579d5a819'], v1: ['0xe8c6Dc39602031A152440311e364818ba25C2Bc1'] },
      8453: { retired: [], v1: ['0xfa48673a7C36A2A768f89AC1ee8C355D5c367B02'] },
      [SEPOLIA]: { retired: ['0x98307499910691aaA93A2D753A02ca5d908D3Cf7'], v1: ['0x4aA261bC595abC6fDEf0255C83e2a9305261753f'] },
      // Oasis Sapphire: 3.2 still lists the 2.10.0 Escrow, so it stays in use as v1.
      23294: { retired: [], v1: ['0x86F2BB9F8f18B5a836b342199a3eC89F282E4018'] }
    }
    for (const [chainId, expected] of Object.entries(cases)) {
      const config = loadPolicy(Number(chainId))
      for (const escrow of expected.retired) assert.ok(config.retiredEscrows?.includes(escrow), `retired on ${chainId}`)
      assert.deepEqual(config.legacyEscrows, expected.v1 ?? [], `v1 on ${chainId}`)
      for (const escrow of [...expected.retired, ...(expected.v1 ?? [])]) assert.ok(!config.escrows.includes(escrow))
      const compiled = compilePolicy(config)
      for (const escrow of expected.retired) assert.equal(compiled.escrowGenerations.get(escrow), 'retired')
    }
  })

  it('a pinned 2.10.0 escrow on another chain is v1 in use', () => {
    const config = loadPolicy(SEPOLIA, undefined, '0x4aA261bC595abC6fDEf0255C83e2a9305261753f')
    assert.deepEqual(config.legacyEscrows, ['0x4aA261bC595abC6fDEf0255C83e2a9305261753f'])
    assert.deepEqual(config.escrows, [])
  })
})

describe('POLICY_FILE validation', () => {
  const write = (content: unknown) => {
    const file = join(mkdtempSync(join(tmpdir(), 'policy-')), 'policy.json')
    writeFileSync(file, JSON.stringify(content))
    return file
  }

  it('accepts the escrow limits', () => {
    const config = loadPolicy(
      SEPOLIA,
      write({ escrowMaxLockedAmount: { [ADDR.ocean]: '5' }, escrowMaxLockSeconds: 60, escrowMaxLockCounts: 2, escrowMaxExpirySeconds: 120, escrowRequireExpiry: true })
    )
    assert.equal(config.escrowMaxLockSeconds, 60)
    assert.equal(config.escrowRequireExpiry, true)
  })

  it('refuses unknown fields and wrong types', () => {
    assert.throws(() => loadPolicy(SEPOLIA, write({ escrowMaxLockSecond: 60 })), /Invalid POLICY_FILE[\s\S]*escrowMaxLockSecond/)
    assert.throws(() => loadPolicy(SEPOLIA, write({ escrowMaxLockSeconds: '60' })), /escrowMaxLockSeconds/)
    assert.throws(() => loadPolicy(SEPOLIA, write({ escrowMaxLockedAmount: { [ADDR.ocean]: '1.5' } })), /escrowMaxLockedAmount/)
    assert.throws(() => loadPolicy(SEPOLIA, write({ escrows: ['0x12'] })), /escrows/)
  })
})
