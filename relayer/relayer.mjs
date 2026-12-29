// One relayer per operator, each with its own key and its own BBC node.
// Env: BBC_RPC, VAULT (address as the node prints it), VAULT_HEX (32 bytes, 0x...),
//      TOKEN (0x...), EVM_CHAIN_ID, OPERATOR_KEY (0x...), START_HEIGHT, PORT,
//      EVM_RPC, EVM_START_BLOCK, STATE_FILE, RELEASE_CMD (optional program, gets the payload hex)
import http from 'node:http';
import fs from 'node:fs';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { encodeAbiParameters, keccak256, getAddress, createPublicClient, http as evmHttp, parseAbi } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';

const env = process.env;
// A missing VAULT would drop the log filter and sign events from any contract.
for (const k of ['BBC_RPC', 'VAULT', 'VAULT_HEX', 'TOKEN', 'EVM_CHAIN_ID', 'OPERATOR_KEY', 'START_HEIGHT', 'EVM_RPC', 'EVM_START_BLOCK']) {
  if (!env[k]) throw new Error('missing env ' + k);
}
const LOCKED_TOPIC = Buffer.from('VaultLocked').toString('hex').padEnd(64, '0');

// The node prints and accepts contract addresses only as lowercase bech32m for its own
// network (bbc1.../tbbc1.../rbbc1...), and prints topic/data as hex without 0x.
// Normalise VAULT once so the filter and the log.contract check compare equal.
const vaultAddr = env.VAULT.trim().toLowerCase();
if (!/^(bbc|tbbc|rbbc)1[02-9ac-hj-np-z]{20,}$/.test(vaultAddr)) {
  throw new Error('VAULT must be the vault address as the node prints it (bech32m bbc1.../tbbc1.../rbbc1...)');
}
if (!/^0x[0-9a-fA-F]{64}$/.test(env.VAULT_HEX)) throw new Error('VAULT_HEX must be 0x + 64 hex chars');
const strip0x = (s) => String(s ?? '').replace(/^0x/, '').toLowerCase();
const account = privateKeyToAccount(env.OPERATOR_KEY);
const file = env.STATE_FILE || 'state.json';
const state = fs.existsSync(file)
  ? JSON.parse(fs.readFileSync(file, 'utf8'))
  : { next: Number(env.START_HEIGHT), evmNext: Number(env.EVM_START_BLOCK), claims: {}, releases: {} };
// Write to a temp file first so a crash cannot leave half a state file.
const save = () => {
  fs.writeFileSync(file + '.tmp', JSON.stringify(state));
  fs.renameSync(file + '.tmp', file);
};
const evm = createPublicClient({ transport: evmHttp(env.EVM_RPC) });
const abi = parseAbi(['event Burned(uint256 indexed burnNonce, address indexed from, bytes32 bbcTo, uint256 amount)']);
const run = promisify(execFile);

async function rpc(method, params = {}) {
  const res = await fetch(env.BBC_RPC, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  const body = await res.json();
  if (body.error) throw new Error(body.error.message);
  return body.result;
}

// Event integers are little-endian.
const le = (b) => BigInt('0x' + (Buffer.from(b).reverse().toString('hex') || '0'));

async function sign(log) {
  const d = Buffer.from(log.data.replace(/^0x/, ''), 'hex');
  // Check the source ourselves instead of relying on the node's filter.
  if (typeof log.contract !== 'string' || log.contract.toLowerCase() !== vaultAddr) return;
  if (strip0x(log.topic) !== LOCKED_TOPIC || d.length !== 76) return;
  const nonce = le(d.subarray(0, 8));
  const to = getAddress('0x' + d.subarray(40, 60).toString('hex'));
  const amount = le(d.subarray(60, 76));
  const hash = keccak256(encodeAbiParameters(
    ['uint256', 'address', 'bytes32', 'uint64', 'address', 'uint256'].map((type) => ({ type })),
    [BigInt(env.EVM_CHAIN_ID), env.TOKEN, env.VAULT_HEX, nonce, to, amount],
  ));
  const signature = await account.signMessage({ message: { raw: hash } });
  state.claims[String(nonce)] = { nonce: String(nonce), to, amount: String(amount), signer: account.address, signature };
}

async function poll() {
  const info = await rpc('bbc_chainInfo');
  // Never sign without the reorg guard: a reversed lock would leave unbacked tokens.
  if (!info.finality?.reorg_guard_enforced) return console.warn('reorg guard off, waiting');
  const safe = info.best_height - info.finality.recommended_confirmations;
  while (state.next <= safe) {
    const to = Math.min(state.next + 999, safe);
    let cursor;
    do {
      const page = await rpc('bbc_getLogs', {
        from_height: state.next, to_height: to, contract: vaultAddr, ...(cursor && { cursor }),
      });
      // Fail closed: if the node cannot serve some blocks' logs, those locks are missing,
      // not absent. Do not sign or advance the cursor past them; retry the range later.
      // The node names this field `unavailable_blocks` (omitted when empty).
      if (!page || !Array.isArray(page.items)) throw new Error('bbc_getLogs: malformed page');
      const missing = page.unavailable_blocks ?? page.unavailable_heights;
      if (missing !== undefined && (!Array.isArray(missing) || missing.length)) {
        throw new Error('node is missing logs (unavailable_blocks); not advancing, use an archive node');
      }
      for (const log of page.items) await sign(log);
      cursor = page.next_cursor;
    } while (cursor);
    state.next = to + 1;
    save();
  }
}

// Burns on the EVM chain become `release` payloads: burn_id | bbc_to | amount (LE u128).
async function pollBurns() {
  if ((await evm.getChainId()) !== Number(env.EVM_CHAIN_ID)) throw new Error('EVM_RPC is on the wrong chain');
  const { number } = await evm.getBlock({ blockTag: 'finalized' });
  while (state.evmNext <= Number(number)) {
    const to = Math.min(state.evmNext + 499, Number(number));
    const logs = await evm.getContractEvents({
      address: env.TOKEN, abi, eventName: 'Burned', fromBlock: BigInt(state.evmNext), toBlock: BigInt(to),
    });
    for (const { args } of logs) {
      const id = keccak256(encodeAbiParameters(
        ['uint256', 'address', 'uint256'].map((type) => ({ type })),
        [BigInt(env.EVM_CHAIN_ID), env.TOKEN, args.burnNonce],
      ));
      const le16 = Buffer.from(args.amount.toString(16).padStart(32, '0'), 'hex').reverse().toString('hex');
      state.releases[String(args.burnNonce)] ??= {
        burnNonce: String(args.burnNonce), bbcTo: args.bbcTo, amount: String(args.amount),
        payload: id + args.bbcTo.slice(2) + le16, submitted: false,
      };
    }
    state.evmNext = to + 1;
    save();
  }
}

// The vault refuses a second release of the same burn, so retrying is safe.
async function submit() {
  if (!env.RELEASE_CMD) return;
  for (const r of Object.values(state.releases).filter((x) => !x.submitted)) {
    // One failing release must not block the ones behind it.
    try {
      await run(env.RELEASE_CMD, [r.payload], { timeout: 120_000 });
      r.submitted = true;
      save();
    } catch (e) {
      console.error('release', r.burnNonce, e.message);
    }
  }
}

export { poll, pollBurns, submit, sign, state };

const isMain = process.argv[1] && import.meta.url === (await import('node:url')).pathToFileURL(process.argv[1]).href;
if (isMain) {
// Users fetch their signatures here, then call claim() themselves.
http.createServer((req, res) => {
  res.setHeader('x-frame-options', 'DENY'); // no clickjacking of the wallet buttons
  res.setHeader('x-content-type-options', 'nosniff');
  if (req.url === '/ethers.js') {
    res.writeHead(200, { 'content-type': 'text/javascript' });
    return res.end(fs.readFileSync(new URL('./node_modules/ethers/dist/ethers.umd.min.js', import.meta.url)));
  }
  if (req.url === '/' || req.url === '/index.html') {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    return res.end(fs.readFileSync(new URL('../web/index.html', import.meta.url)));
  }
  if (req.url === '/status') {
    res.writeHead(200, { 'content-type': 'application/json', 'access-control-allow-origin': '*' });
    return res.end(JSON.stringify({
      token: env.TOKEN, vault: vaultAddr, vaultHex: env.VAULT_HEX, chainId: Number(env.EVM_CHAIN_ID),
      scannedBbc: state.next, releases: Object.values(state.releases),
    }));
  }
  const who = req.url.split('/claims/')[1]?.toLowerCase();
  res.writeHead(200, { 'content-type': 'application/json', 'access-control-allow-origin': '*' });
  res.end(JSON.stringify(Object.values(state.claims).filter((c) => c.to.toLowerCase() === who)));
}).listen(Number(env.PORT || 8787), env.HOST || '127.0.0.1'); // local only unless HOST is set

for (;;) {
  // Each job fails on its own, so one outage does not stall the others.
  for (const job of [poll, pollBurns, submit]) await job().catch((e) => console.error(job.name, e.message));
  await new Promise((r) => setTimeout(r, 30_000));
}
}
