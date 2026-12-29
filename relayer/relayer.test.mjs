// Relayer, bech32m & EVM submitter tests against fake BBC & EVM nodes (no network).
import test from 'node:test';
import assert from 'node:assert/strict';
import { recoverTypedDataAddress } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { Wallet } from 'ethers';
import { encodeBbcAddress, decodeBbcAddress } from './bech32m.mjs';

const VAULT_HEX = '0x' + 'ab'.repeat(32);
const VAULT = encodeBbcAddress('bbc', VAULT_HEX);

process.env.BBC_RPC = 'http://bbc.invalid/rpc';
process.env.BBC_CHAIN_ID = '3149922305';
process.env.BBC_GENESIS_ID = '0x' + '9e'.repeat(32);
process.env.ALLOW_PLAINTEXT_OPERATOR_KEY = '1'; // local tests only
process.env.VAULT = VAULT.toUpperCase().replace('BBC1', 'bbc1'); // uppercase body is normalised
process.env.VAULT_HEX = VAULT_HEX;
process.env.TOKEN = '0x' + '11'.repeat(20);
process.env.EVM_CHAIN_ID = '84532';
process.env.OPERATOR_KEY = '0x' + '01'.repeat(32); // throwaway test key
process.env.START_HEIGHT = '100';
process.env.EVM_RPC = 'http://evm.invalid';
process.env.EVM_START_BLOCK = '0';
process.env.EVM_RESCAN_BLOCKS = '5';
process.env.STATE_FILE = '/tmp/bbc-relayer-test-state-' + process.pid + '.json';

const { poll, pollBurns, computeClaimId, computeBurnId, state } = await import('./relayer.mjs');
const { EIP712_TYPES, claimDomain, claimMessage, submitClaimTx } = await import('./evm-submitter.mjs');

const LOCKED = Buffer.from('VaultLocked').toString('hex').padEnd(64, '0');
function lockData(nonce, amount) {
  const b = Buffer.alloc(76);
  b.writeBigUInt64LE(BigInt(nonce), 0);
  b.fill(0x22, 8, 40);
  b.fill(0x33, 40, 60);
  let a = BigInt(amount);
  for (let i = 0; i < 16; i++) { b[60 + i] = Number(a & 0xffn); a >>= 8n; }
  return b.toString('hex');
}
const txIdHex = (n) => n.toString(16).padStart(64, '0');
const log = (nonce, eventIdx = 0) => ({
  height: 101,
  txid: txIdHex(nonce),
  index: eventIdx,
  contract: VAULT,
  topic: LOCKED,
  data: lockData(nonce, 10n ** 18n),
});

let pages = [];
let calls = [];
let chainInfoOverride = null;
let httpStatusOverride = 200;
globalThis.fetch = async (_url, init) => {
  const { method, params } = JSON.parse(init.body);
  calls.push({ method, params });
  if (httpStatusOverride !== 200) {
    return { ok: false, status: httpStatusOverride, headers: { get: () => null }, text: async () => '{}', json: async () => ({}) };
  }
  let result;
  if (method === 'bbc_chainInfo') {
    result = chainInfoOverride ?? {
      chain_id: 3149922305,
      genesis_id: '9e'.repeat(32),
      best_height: 400,
      finality: { reorg_guard_enforced: true, recommended_confirmations: 120 },
    };
  } else if (method === 'bbc_getLogs') {
    result = pages.shift();
  } else throw new Error('unexpected ' + method);
  const text = JSON.stringify({ jsonrpc: '2.0', id: 1, result });
  return { ok: true, status: 200, headers: { get: () => null }, text: async () => text, json: async () => JSON.parse(text) };
};

function reset() {
  state.next = 100;
  state.evmNext = 0;
  state.claims = {};
  state.releases = {};
  state.submissions = {};
  calls = [];
  chainInfoOverride = null;
  httpStatusOverride = 200;
}

test('M-4: bech32m roundtrip matches bbc-crypto and rejects bit-flip or bad HRP', () => {
  const enc = encodeBbcAddress('bbc', VAULT_HEX);
  assert.ok(enc.startsWith('bbc1'));
  const dec = decodeBbcAddress(enc);
  assert.equal(dec.hrp, 'bbc');
  assert.equal(dec.hex, VAULT_HEX);

  // Bit flip in checksum/payload must fail
  const lastChar = enc.slice(-1);
  const bad = enc.slice(0, -1) + (lastChar === 'q' ? 'p' : 'q');
  assert.throws(() => decodeBbcAddress(bad), /bad checksum/);
  assert.throws(() => decodeBbcAddress('bc1' + enc.slice(4)), /unsupported HRP/);
});

test('signs finalized VaultLocked logs with EIP-712 keyed by (txid, eventIndex) and advances cursor', async () => {
  reset();
  pages = [{ items: [log(1, 2)], next_cursor: null, from_height: 100, to_height: 280 }];
  await poll();
  assert.equal(state.next, 281);
  const claimId = computeClaimId('0x' + txIdHex(1), 2);
  const claim = state.claims[claimId];
  assert.ok(claim);
  assert.equal(claim.lockNonce, '1');
  assert.equal(claim.bbcEventIndex, 2);

  const recovered = await recoverTypedDataAddress({
    domain: claimDomain(84532, process.env.TOKEN),
    types: EIP712_TYPES,
    primaryType: 'Claim',
    message: claimMessage(3149922305, VAULT_HEX, claim),
    signature: claim.signature,
  });
  assert.equal(recovered.toLowerCase(), claim.signer.toLowerCase());
});

test('fails closed on BBC chain_id mismatch and HTTP error (M-5)', async () => {
  reset();
  chainInfoOverride = {
    chain_id: 0xbbc00003,
    genesis_id: '9e'.repeat(32),
    best_height: 400,
    finality: { reorg_guard_enforced: true, recommended_confirmations: 120 },
  };
  await assert.rejects(poll(), /chain_id mismatch/);

  reset();
  httpStatusOverride = 502;
  await assert.rejects(poll(), /HTTP 502/);
  assert.equal(state.next, 100);
});

test('fails closed on unavailable_blocks: no signing, no cursor advance', async () => {
  reset();
  pages = [{ items: [log(2)], next_cursor: null, unavailable_blocks: [150] }];
  await assert.rejects(poll(), /unavailable_blocks/);
  assert.equal(state.next, 100);
  assert.equal(Object.keys(state.claims).length, 0);
});

test('M-1: later page unavailable_blocks does NOT leak Page-1 signatures into state.claims', async () => {
  reset();
  pages = [
    { items: [log(10), log(11)], next_cursor: 'c1' },
    { items: [log(12)], next_cursor: null, unavailable_blocks: [200] },
  ];
  await assert.rejects(poll(), /missing logs/);
  assert.equal(state.next, 100);
  assert.equal(Object.keys(state.claims).length, 0, 'Page-1 logs must not be signed before full range succeeds');
});

test('fails closed on a malformed page or malformed unavailable_blocks', async () => {
  reset();
  pages = [{ next_cursor: null }];
  await assert.rejects(poll(), /malformed/);
  pages = [{ items: [log(4)], next_cursor: null, unavailable_blocks: 'x' }];
  await assert.rejects(poll(), /missing logs/);
  assert.equal(state.next, 100);
});

test('legacy unavailable_heights is also treated as missing logs', async () => {
  reset();
  pages = [{ items: [], next_cursor: null, unavailable_heights: [120] }];
  await assert.rejects(poll(), /missing logs/);
  assert.equal(state.next, 100);
});

test('ignores logs from other contracts or topics, accepts 0x-prefixed topic', async () => {
  reset();
  pages = [{
    items: [
      { ...log(5), contract: encodeBbcAddress('bbc', '0x' + '12'.repeat(32)) },
      { ...log(6), topic: 'ff'.repeat(32) },
      { ...log(7), topic: '0x' + LOCKED },
      { ...log(8), data: '00' },
    ],
    next_cursor: null,
  }];
  await poll();
  const keys = Object.keys(state.claims);
  assert.equal(keys.length, 1);
  assert.equal(keys[0], computeClaimId('0x' + txIdHex(7), 0));
});

test('does not scan when the reorg guard is off', async () => {
  reset();
  chainInfoOverride = {
    chain_id: 3149922305,
    genesis_id: '9e'.repeat(32),
    best_height: 400,
    finality: { reorg_guard_enforced: false, recommended_confirmations: 120 },
  };
  pages = [{ items: [log(9)], next_cursor: null }];
  await poll();
  assert.equal(state.next, 100);
});

test('pollBurns uses finalized block tag, halves chunks on RPC error, and is idempotent on rescan', async () => {
  reset();
  state.evmNext = 100;
  const burnId0 = computeBurnId(0n);
  let ranges = [];
  let failOnce = true;

  const fakeEvm = {
    getChainId: async () => 84532,
    getBlock: async ({ blockTag }) => {
      assert.equal(blockTag, 'finalized');
      return { number: 200n };
    },
    getContractEvents: async ({ fromBlock, toBlock }) => {
      ranges.push([Number(fromBlock), Number(toBlock)]);
      if (failOnce) {
        failOnce = false;
        throw new Error('too many results');
      }
      if (Number(fromBlock) <= 150 && Number(toBlock) >= 150) {
        return [{
          transactionHash: '0x' + 'aa'.repeat(32),
          logIndex: 0,
          blockNumber: 150n,
          args: {
            burnNonce: 0n,
            burnId: burnId0,
            from: '0x' + '22'.repeat(20),
            bbcTo: '0x' + 'cc'.repeat(32),
            amount: 5n * 10n ** 18n,
          },
        }];
      }
      return [];
    },
  };

  await pollBurns(fakeEvm);
  assert.equal(state.evmNext, 201);
  assert.equal(Object.keys(state.releases).length, 1);
  assert.equal(ranges[0][0], 95);
  assert.ok(ranges.length >= 2);

  await pollBurns(fakeEvm);
  assert.equal(Object.keys(state.releases).length, 1);
});

test('evm-submitter: verifies sigs, enforces gas cap, replaces stuck tx on same nonce, verifies receipt', async () => {
  const op1 = privateKeyToAccount('0x' + '01'.repeat(32));
  const op2 = privateKeyToAccount('0x' + '02'.repeat(32));
  const ops = new Set([op1.address.toLowerCase(), op2.address.toLowerCase()]);

  const claim = {
    bbcTxId: '0x' + 'dd'.repeat(32),
    bbcEventIndex: 0,
    lockNonce: '42',
    to: '0x' + '33'.repeat(20),
    amount: String(10n ** 18n),
  };
  const domain = claimDomain(84532, process.env.TOKEN);
  const message = claimMessage(3149922305, VAULT_HEX, claim);
  const sig1 = await op1.signTypedData({ domain, types: EIP712_TYPES, primaryType: 'Claim', message });
  const sig2 = await op2.signTypedData({ domain, types: EIP712_TYPES, primaryType: 'Claim', message });

  let claimedOnChain = false;
  let receipt = null;
  let sentTxs = [];

  const mockPublic = {
    readContract: async ({ functionName, args }) => {
      if (functionName === 'isClaimed') return claimedOnChain;
      if (functionName === 'paused') return false;
      if (functionName === 'threshold') return 2n;
      if (functionName === 'isOperator') return ops.has(args[0].toLowerCase());
      throw new Error('unexpected read ' + functionName);
    },
    getTransactionReceipt: async () => receipt,
    simulateContract: async () => ({}),
    estimateContractGas: async () => 150_000n,
    estimateFeesPerGas: async () => ({ maxFeePerGas: 1_000_000_000n, maxPriorityFeePerGas: 100_000_000n }),
    getTransactionCount: async () => 7,
  };
  const mockWallet = {
    writeContract: async (req) => {
      sentTxs.push(req);
      return '0x' + String(sentTxs.length).padStart(64, '0');
    },
  };

  await assert.rejects(
    submitClaimTx({
      publicClient: mockPublic,
      walletClient: mockWallet,
      submitterAddress: op1.address,
      tokenAddress: process.env.TOKEN,
      evmChainId: 84532,
      bbcChainId: 3149922305,
      bbcVault: VAULT_HEX,
      claim,
      signatures: [sig1, sig2],
      maxGasWei: 1n,
      dryRun: false,
    }),
    /gas cap exceeded/,
  );

  const first = await submitClaimTx({
    publicClient: mockPublic,
    walletClient: mockWallet,
    submitterAddress: op1.address,
    tokenAddress: process.env.TOKEN,
    evmChainId: 84532,
    bbcChainId: 3149922305,
    bbcVault: VAULT_HEX,
    claim,
    signatures: [sig2, sig1],
    dryRun: false,
    nowMs: () => 1_000,
  });
  assert.equal(first.status, 'submitted');
  assert.equal(first.nonce, 7);

  const stillPending = await submitClaimTx({
    publicClient: mockPublic,
    walletClient: mockWallet,
    submitterAddress: op1.address,
    tokenAddress: process.env.TOKEN,
    evmChainId: 84532,
    bbcChainId: 3149922305,
    bbcVault: VAULT_HEX,
    claim,
    signatures: [sig1, sig2],
    pending: first,
    dryRun: false,
    nowMs: () => 60_000,
  });
  assert.equal(stillPending.status, 'pending');
  assert.equal(sentTxs.length, 1);

  const replaced = await submitClaimTx({
    publicClient: mockPublic,
    walletClient: mockWallet,
    submitterAddress: op1.address,
    tokenAddress: process.env.TOKEN,
    evmChainId: 84532,
    bbcChainId: 3149922305,
    bbcVault: VAULT_HEX,
    claim,
    signatures: [sig1, sig2],
    pending: first,
    dryRun: false,
    nowMs: () => 200_000,
  });
  assert.equal(replaced.status, 'replaced');
  assert.equal(replaced.nonce, 7);
  assert.equal(sentTxs.length, 2);

  receipt = { status: 'success', blockNumber: 999n };
  claimedOnChain = true;
  const done = await submitClaimTx({
    publicClient: mockPublic,
    walletClient: mockWallet,
    submitterAddress: op1.address,
    tokenAddress: process.env.TOKEN,
    evmChainId: 84532,
    bbcChainId: 3149922305,
    bbcVault: VAULT_HEX,
    claim,
    signatures: [sig1, sig2],
    pending: replaced,
    dryRun: false,
  });
  assert.equal(done.status, 'already_claimed');
});

// ---------------------------------------------------------------------------
// Base-side r1 findings (BR1-1 .. BR1-9, L-6, M-3/M-5 partials)
// ---------------------------------------------------------------------------
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import nodePath from 'node:path';

const { windowsAclIsPrivate, readJsonBounded } = await import('./relayer.mjs');

function startup(overrides) {
  const e = { ...process.env, STATE_FILE: '/tmp/bbc-relayer-startup-' + process.pid + '.json', ...overrides };
  for (const [k, v] of Object.entries(overrides)) if (v === undefined) delete e[k];
  const r = spawnSync(process.execPath, ['-e', "import('./relayer.mjs').then(() => console.log('STARTED'))"], {
    cwd: new URL('.', import.meta.url).pathname, env: e, encoding: 'utf8', timeout: 20_000,
  });
  return { ok: r.status === 0 && r.stdout.includes('STARTED'), err: r.stderr };
}

test('BR1-2: startup requires BBC_CHAIN_ID and BBC_GENESIS_ID (no mainnet default)', () => {
  assert.equal(startup({}).ok, true);
  const noChain = startup({ BBC_CHAIN_ID: undefined });
  assert.equal(noChain.ok, false);
  assert.match(noChain.err, /missing env BBC_CHAIN_ID/);
  const noGen = startup({ BBC_GENESIS_ID: undefined });
  assert.equal(noGen.ok, false);
  assert.match(noGen.err, /missing env BBC_GENESIS_ID/);
  assert.equal(startup({ BBC_GENESIS_ID: 'abc' }).ok, false);
});

test('BR1-2: poll fails closed when the node omits chain_id or genesis_id, or genesis differs', async () => {
  for (const info of [
    { best_height: 400, genesis_id: '9e'.repeat(32), finality: { reorg_guard_enforced: true, recommended_confirmations: 120 } },
    { chain_id: 3149922305, best_height: 400, finality: { reorg_guard_enforced: true, recommended_confirmations: 120 } },
    { chain_id: 3149922305, genesis_id: '9f'.repeat(32), best_height: 400, finality: { reorg_guard_enforced: true, recommended_confirmations: 120 } },
  ]) {
    reset();
    chainInfoOverride = info;
    pages = [{ items: [log(21)], next_cursor: null }];
    await assert.rejects(poll());
    assert.equal(state.next, 100);
    assert.equal(Object.keys(state.claims).length, 0);
  }
});

test('BR1-4: plaintext OPERATOR_KEY refused unless ALLOW_PLAINTEXT_OPERATOR_KEY=1', () => {
  const r = startup({ ALLOW_PLAINTEXT_OPERATOR_KEY: undefined });
  assert.equal(r.ok, false);
  assert.match(r.err, /refusing plaintext OPERATOR_KEY/);
});

test('BR1-4 / M-3: keystore loads only with private permissions; Windows ACL parser', () => {
  const dir = fs.mkdtempSync(nodePath.join(os.tmpdir(), 'bbc-ks-'));
  const ks = nodePath.join(dir, 'op.json');
  const pw = nodePath.join(dir, 'op.pass');
  const w = Wallet.createRandom(); // throwaway
  fs.writeFileSync(ks, w.encryptSync('test-password'), { mode: 0o600 });
  fs.writeFileSync(pw, 'test-password\n', { mode: 0o600 });
  const base = { OPERATOR_KEY: undefined, OPERATOR_KEYSTORE_FILE: ks, OPERATOR_KEYSTORE_PASSWORD_FILE: pw };
  assert.equal(startup(base).ok, true);
  fs.chmodSync(ks, 0o644);
  const loose = startup(base);
  assert.equal(loose.ok, false);
  assert.match(loose.err, /0600/);
  fs.rmSync(dir, { recursive: true, force: true });

  const f = 'C:\\keys\\op.json';
  assert.equal(windowsAclIsPrivate(f + ' PC\\blazar:(F)\n                    NT AUTHORITY\\SYSTEM:(F)\n                    BUILTIN\\Administrators:(F)\n\nSuccessfully processed 1 files', f, 'PC\\blazar'), true);
  assert.equal(windowsAclIsPrivate(f + ' PC\\blazar:(F)\n                    BUILTIN\\Users:(R)', f, 'PC\\blazar'), false);
  assert.equal(windowsAclIsPrivate(f + ' Everyone:(R)', f, 'PC\\blazar'), false);
  assert.equal(windowsAclIsPrivate('', f, 'PC\\blazar'), false);
});

test('BR1-6: VAULT prefix must match BBC_CHAIN_ID', () => {
  const tbbc = encodeBbcAddress('tbbc', VAULT_HEX);
  const r = startup({ VAULT: tbbc });
  assert.equal(r.ok, false);
  assert.match(r.err, /does not match BBC_CHAIN_ID/);
  const rbbc = encodeBbcAddress('rbbc', VAULT_HEX);
  assert.equal(startup({ VAULT: rbbc, BBC_CHAIN_ID: '3149922307' }).ok, true);
});

test('BR1-5: a malformed log mid-range leaves no earlier signatures in state.claims', async () => {
  reset();
  pages = [{ items: [log(30), { ...log(31), txid: 'zz' }, log(32)], next_cursor: null }];
  await assert.rejects(poll(), /txid/);
  assert.equal(state.next, 100);
  assert.equal(Object.keys(state.claims).length, 0);
});

test('BR1-7: oversized RPC responses are rejected (declared and streamed)', async () => {
  const big = 'x'.repeat(100);
  await assert.rejects(readJsonBounded({ headers: { get: () => '1000' }, text: async () => '{}' }, 500), /too large/);
  const stream = new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode('{"a":"' + big + '"}')); c.close(); } });
  await assert.rejects(readJsonBounded({ headers: { get: () => null }, body: stream }, 50), /too large/);
  const ok = new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode('{"a":1}')); c.close(); } });
  assert.deepEqual(await readJsonBounded({ headers: { get: () => null }, body: ok }, 50), { a: 1 });
});

test('L-6: pollBurns ignores Burned logs with zero or > 100 BBC amounts', async () => {
  reset();
  state.evmNext = 10;
  const mk = (nonce, amount) => ({
    transactionHash: '0x' + 'aa'.repeat(32), logIndex: 0, blockNumber: 12n,
    args: { burnNonce: BigInt(nonce), burnId: computeBurnId(BigInt(nonce)), from: '0x' + '22'.repeat(20), bbcTo: '0x' + 'cc'.repeat(32), amount },
  });
  const fakeEvm = {
    getChainId: async () => 84532,
    getBlock: async () => ({ number: 20n }),
    getContractEvents: async () => [mk(0, 0n), mk(1, 100n * 10n ** 18n + 1n), mk(2, 10n ** 18n)],
  };
  await pollBurns(fakeEvm);
  assert.deepEqual(Object.values(state.releases).map((r) => r.burnNonce), ['2']);
});

async function threeSignerFixture() {
  const ops = ['11', '22', '33'].map((b) => privateKeyToAccount('0x' + b.repeat(32)));
  const set = new Set(ops.map((o) => o.address.toLowerCase()));
  const claim = { bbcTxId: '0x' + 'de'.repeat(32), bbcEventIndex: 1, lockNonce: '7', to: '0x' + '33'.repeat(20), amount: String(10n ** 18n) };
  const domain = claimDomain(84532, process.env.TOKEN);
  const message = claimMessage(3149922305, VAULT_HEX, claim);
  const sigs = [];
  for (const o of ops) sigs.push(await o.signTypedData({ domain, types: EIP712_TYPES, primaryType: 'Claim', message }));
  return { ops, set, claim, sigs };
}

test('BR1-1: with all 3 operator signatures and threshold 2, the submitter passes exactly 2 sorted sigs', async () => {
  const { ops, set, claim, sigs } = await threeSignerFixture();
  let simulated;
  const pub = {
    readContract: async ({ functionName, args }) => {
      if (functionName === 'isClaimed') return false;
      if (functionName === 'paused') return false;
      if (functionName === 'threshold') return 2n;
      if (functionName === 'isOperator') return set.has(args[0].toLowerCase());
      throw new Error('unexpected ' + functionName);
    },
    simulateContract: async ({ args }) => {
      simulated = args[5];
      if (simulated.length !== 2) throw new Error('InvalidSignatureCount');
      return {};
    },
    estimateContractGas: async () => 150_000n,
    estimateFeesPerGas: async () => ({ maxFeePerGas: 1_000_000_000n, maxPriorityFeePerGas: 100_000_000n }),
    getTransactionCount: async () => 3,
  };
  const res = await submitClaimTx({
    publicClient: pub, walletClient: {}, submitterAddress: ops[0].address, tokenAddress: process.env.TOKEN,
    evmChainId: 84532, bbcChainId: 3149922305, bbcVault: VAULT_HEX, claim, signatures: sigs, dryRun: true,
  });
  assert.equal(res.status, 'dry_run');
  assert.equal(simulated.length, 2);
  assert.equal(res.sigCount, 2);
});

test('BR1-9: receipt lookup RPC error is unknown (no replacement); intent persisted before send', async () => {
  const { ops, set, claim, sigs } = await threeSignerFixture();
  const sent = [];
  const persisted = [];
  const pub = {
    readContract: async ({ functionName, args }) => {
      if (functionName === 'isClaimed') return false;
      if (functionName === 'paused') return false;
      if (functionName === 'threshold') return 2n;
      if (functionName === 'isOperator') return set.has(args[0].toLowerCase());
      throw new Error('unexpected ' + functionName);
    },
    getTransactionReceipt: async () => { const e = new Error('fetch failed'); e.name = 'HttpRequestError'; throw e; },
    simulateContract: async () => ({}),
    estimateContractGas: async () => 150_000n,
    estimateFeesPerGas: async () => ({ maxFeePerGas: 1_000_000_000n, maxPriorityFeePerGas: 100_000_000n }),
    getTransactionCount: async () => 3,
  };
  const wallet = { writeContract: async (req) => { assert.equal(persisted.at(-1)?.status, 'sending', 'intent persisted before send'); sent.push(req); return '0x' + '01'.repeat(32); } };
  const pending = { txHash: '0x' + '02'.repeat(32), nonce: 3, maxFeePerGas: '1', maxPriorityFeePerGas: '1', sentAt: 0 };
  const unknown = await submitClaimTx({
    publicClient: pub, walletClient: wallet, submitterAddress: ops[0].address, tokenAddress: process.env.TOKEN,
    evmChainId: 84532, bbcChainId: 3149922305, bbcVault: VAULT_HEX, claim, signatures: sigs, pending, dryRun: false,
    nowMs: () => 10_000_000,
  });
  assert.equal(unknown.status, 'unknown');
  assert.equal(sent.length, 0);

  // Not found -> eligible for same-nonce replacement once stuck.
  pub.getTransactionReceipt = async () => { const e = new Error('not found'); e.name = 'TransactionReceiptNotFoundError'; throw e; };
  const replaced = await submitClaimTx({
    publicClient: pub, walletClient: wallet, submitterAddress: ops[0].address, tokenAddress: process.env.TOKEN,
    evmChainId: 84532, bbcChainId: 3149922305, bbcVault: VAULT_HEX, claim, signatures: sigs, pending, dryRun: false,
    nowMs: () => 10_000_000, persist: async (r) => persisted.push(r),
  });
  assert.equal(replaced.status, 'replaced');
  assert.equal(replaced.nonce, 3);
  assert.equal(persisted[0].status, 'sending');
});
