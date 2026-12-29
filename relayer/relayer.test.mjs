// Relayer tests against a fake BBC node shaped like crates/bbc-rpc (no network).
import test from 'node:test';
import assert from 'node:assert/strict';

const VAULT = 'bbc1' + 'q'.repeat(58);
process.env.BBC_RPC = 'http://bbc.invalid/rpc';
process.env.VAULT = VAULT.toUpperCase().replace('BBC1', 'bbc1'); // uppercase body is normalised
process.env.VAULT_HEX = '0x' + 'ab'.repeat(32);
process.env.TOKEN = '0x' + '11'.repeat(20);
process.env.EVM_CHAIN_ID = '84532';
process.env.OPERATOR_KEY = '0x' + '01'.repeat(32); // throwaway test key
process.env.START_HEIGHT = '100';
process.env.EVM_RPC = 'http://evm.invalid';
process.env.EVM_START_BLOCK = '0';

const { poll, state } = await import('./relayer.mjs');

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
const log = (nonce) => ({ height: 101, contract: VAULT, topic: LOCKED, data: lockData(nonce, 10n ** 18n) });

let pages = [];
let calls = [];
globalThis.fetch = async (_url, init) => {
  const { method, params } = JSON.parse(init.body);
  calls.push({ method, params });
  let result;
  if (method === 'bbc_chainInfo') {
    result = { best_height: 400, finality: { reorg_guard_enforced: true, recommended_confirmations: 120 } };
  } else if (method === 'bbc_getLogs') {
    result = pages.shift();
  } else throw new Error('unexpected ' + method);
  return { json: async () => ({ jsonrpc: '2.0', id: 1, result }) };
};

function reset() {
  state.next = 100;
  state.claims = {};
  calls = [];
}

test('signs finalized VaultLocked logs and advances the cursor', async () => {
  reset();
  pages = [{ items: [log(1)], next_cursor: null, from_height: 100, to_height: 280 }];
  await poll();
  assert.equal(state.next, 281);
  assert.equal(Object.keys(state.claims).length, 1);
  assert.equal(state.claims['1'].amount, String(10n ** 18n));
  const q = calls.find((c) => c.method === 'bbc_getLogs');
  assert.equal(q.params.contract, VAULT);
  assert.equal(q.params.from_height, 100);
  assert.equal(q.params.to_height, 280);
});

test('fails closed on unavailable_blocks: no signing, no cursor advance', async () => {
  reset();
  pages = [{ items: [log(2)], next_cursor: null, unavailable_blocks: [150] }];
  await assert.rejects(poll(), /unavailable_blocks/);
  assert.equal(state.next, 100);
  assert.equal(Object.keys(state.claims).length, 0);
});

test('fails closed when a later page of the range is missing blocks', async () => {
  reset();
  pages = [
    { items: [], next_cursor: 'c1' },
    { items: [log(3)], next_cursor: null, unavailable_blocks: [200] },
  ];
  await assert.rejects(poll(), /missing logs/);
  assert.equal(state.next, 100);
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
      { ...log(5), contract: 'bbc1' + 'p'.repeat(58) },
      { ...log(6), topic: 'ff'.repeat(32) },
      { ...log(7), topic: '0x' + LOCKED },
      { ...log(8), data: '00' },
    ],
    next_cursor: null,
  }];
  await poll();
  assert.deepEqual(Object.keys(state.claims), ['7']);
});

test('does not scan when the reorg guard is off', async () => {
  reset();
  const orig = globalThis.fetch;
  globalThis.fetch = async () => ({ json: async () => ({ result: { best_height: 400, finality: { reorg_guard_enforced: false, recommended_confirmations: 120 } } }) });
  pages = [{ items: [log(9)], next_cursor: null }];
  await poll();
  globalThis.fetch = orig;
  assert.equal(state.next, 100);
});
