// One relayer per operator, each with its own key and its own BBC node.
// Env: BBC_RPC, BBC_CHAIN_ID (default 3149922305 = 0xBBC00001), BBC_GENESIS_ID (optional),
//      VAULT (bech32m as the node prints it), VAULT_HEX (32 bytes, 0x...),
//      TOKEN (0x...), EVM_CHAIN_ID (84532 Base Sepolia / 8453 Base Mainnet),
//      OPERATOR_KEY (0x...), START_HEIGHT, PORT, HOST,
//      EVM_RPC (comma-separated for fallback), EVM_START_BLOCK,
//      EVM_RESCAN_BLOCKS (default 5), STATE_FILE,
//      RELEASE_CMD (optional program, gets the 80-byte payload hex),
//      SUBMIT_CLAIMS (default 0), DRY_RUN (default 1), MAX_GAS_WEI, PEER_URLS
import http from 'node:http';
import fs from 'node:fs';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import {
  encodeAbiParameters,
  keccak256,
  getAddress,
  createPublicClient,
  createWalletClient,
  fallback,
  http as evmHttp,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import {
  WRAPPED_BBC_ABI,
  EIP712_TYPES,
  claimDomain,
  claimMessage,
  submitClaimTx,
} from './evm-submitter.mjs';

const env = process.env;
// A missing VAULT would drop the log filter and sign events from any contract.
for (const k of ['BBC_RPC', 'VAULT', 'VAULT_HEX', 'TOKEN', 'EVM_CHAIN_ID', 'OPERATOR_KEY', 'START_HEIGHT', 'EVM_RPC', 'EVM_START_BLOCK']) {
  if (!env[k]) throw new Error('missing env ' + k);
}
const LOCKED_TOPIC = Buffer.from('VaultLocked').toString('hex').padEnd(64, '0');
const BBC_CHAIN_ID = Number(env.BBC_CHAIN_ID || 3149922305);
const BBC_MIN_CONFIRMATIONS = Math.max(120, Number(env.BBC_MIN_CONFIRMATIONS || 120));
const EVM_CHAIN_ID = Number(env.EVM_CHAIN_ID);
const TOKEN_ADDR = getAddress(env.TOKEN);
const EVM_RESCAN_BLOCKS = Math.max(0, Number(env.EVM_RESCAN_BLOCKS || 5));

// The node prints and accepts contract addresses only as lowercase bech32m for its own
// network (bbc1.../tbbc1.../rbbc1...), and prints topic/data as hex without 0x.
const vaultAddr = env.VAULT.trim().toLowerCase();
if (!/^(bbc|tbbc|rbbc)1[02-9ac-hj-np-z]{20,}$/.test(vaultAddr)) {
  throw new Error('VAULT must be the vault address as the node prints it (bech32m bbc1.../tbbc1.../rbbc1...)');
}
if (!/^0x[0-9a-fA-F]{64}$/.test(env.VAULT_HEX)) throw new Error('VAULT_HEX must be 0x + 64 hex chars');
const VAULT_HEX = env.VAULT_HEX.toLowerCase();

const strip0x = (s) => String(s ?? '').replace(/^0x/, '').toLowerCase();
const account = privateKeyToAccount(env.OPERATOR_KEY);
const file = env.STATE_FILE || 'state.json';
const defaultState = () => ({
  next: Number(env.START_HEIGHT),
  evmNext: Number(env.EVM_START_BLOCK),
  claims: {},
  releases: {},
  submissions: {},
});
const state = fs.existsSync(file)
  ? { ...defaultState(), ...JSON.parse(fs.readFileSync(file, 'utf8')) }
  : defaultState();

// Write to a temp file first so a crash cannot leave half a state file.
const save = () => {
  fs.writeFileSync(file + '.tmp', JSON.stringify(state, null, 2));
  fs.renameSync(file + '.tmp', file);
};

// Multi-RPC fallback transport for Base.
const evmUrls = env.EVM_RPC.split(',').map((u) => u.trim()).filter(Boolean);
const evmTransport = evmUrls.length > 1
  ? fallback(evmUrls.map((u) => evmHttp(u, { timeout: 15_000 })))
  : evmHttp(evmUrls[0], { timeout: 15_000 });
const evm = createPublicClient({ transport: evmTransport });
const evmWallet = createWalletClient({ account, transport: evmTransport });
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

export function computeClaimId(bbcTxId, bbcEventIndex) {
  return keccak256(
    encodeAbiParameters(
      [{ type: 'bytes32' }, { type: 'uint32' }],
      [bbcTxId, Number(bbcEventIndex)],
    ),
  );
}

export function computeBurnId(burnNonce) {
  return keccak256(
    encodeAbiParameters(
      [
        { type: 'uint256' },
        { type: 'address' },
        { type: 'uint32' },
        { type: 'bytes32' },
        { type: 'uint256' },
      ],
      [BigInt(EVM_CHAIN_ID), TOKEN_ADDR, BBC_CHAIN_ID, VAULT_HEX, BigInt(burnNonce)],
    ),
  );
}

async function sign(log) {
  const d = Buffer.from(strip0x(log.data), 'hex');
  // Check the source ourselves instead of relying on the node's filter.
  if (typeof log.contract !== 'string' || log.contract.toLowerCase() !== vaultAddr) return;
  if (strip0x(log.topic) !== LOCKED_TOPIC || d.length !== 76) return;

  // Replay protection requires exact BBC txid (32 bytes) and event index (u32).
  const rawTxId = strip0x(log.txid);
  if (!/^[0-9a-f]{64}$/.test(rawTxId)) {
    throw new Error('bbc_getLogs: VaultLocked log missing valid 32-byte txid');
  }
  const bbcTxId = '0x' + rawTxId;
  const bbcEventIndex = log.index;
  if (!Number.isInteger(bbcEventIndex) || bbcEventIndex < 0 || bbcEventIndex > 0xffffffff) {
    throw new Error('bbc_getLogs: VaultLocked log missing valid uint32 event index');
  }

  const lockNonce = le(d.subarray(0, 8));
  const to = getAddress('0x' + d.subarray(40, 60).toString('hex'));
  const amount = le(d.subarray(60, 76));
  const claimId = computeClaimId(bbcTxId, bbcEventIndex);

  // Idempotent: do not re-sign an already-recorded claimId.
  if (state.claims[claimId]) return;

  const claim = {
    claimId,
    bbcChainId: BBC_CHAIN_ID,
    bbcVault: VAULT_HEX,
    bbcTxId,
    bbcEventIndex,
    lockNonce: String(lockNonce),
    to,
    amount: String(amount),
    height: log.height ?? null,
  };

  const signature = await account.signTypedData({
    domain: claimDomain(EVM_CHAIN_ID, TOKEN_ADDR),
    types: EIP712_TYPES,
    primaryType: 'Claim',
    message: claimMessage(BBC_CHAIN_ID, VAULT_HEX, claim),
  });

  state.claims[claimId] = { ...claim, signer: account.address, signature };
}

async function poll() {
  const info = await rpc('bbc_chainInfo');
  if (info.chain_id !== undefined && Number(info.chain_id) !== BBC_CHAIN_ID) {
    throw new Error('BBC_RPC chain_id mismatch: got ' + info.chain_id + ', expected ' + BBC_CHAIN_ID);
  }
  if (env.BBC_GENESIS_ID && strip0x(info.genesis_id) !== strip0x(env.BBC_GENESIS_ID)) {
    throw new Error('BBC_RPC genesis_id mismatch');
  }
  // Never sign without the reorg guard unless explicitly opted in for beta mainnet.
  if (!info.finality?.reorg_guard_enforced && env.ALLOW_WITHOUT_REORG_GUARD !== '1') {
    return console.warn('reorg guard off, waiting');
  }
  const requiredConfs = Math.max(
    BBC_MIN_CONFIRMATIONS,
    Number(info.finality?.recommended_confirmations ?? BBC_MIN_CONFIRMATIONS),
  );
  const safe = info.best_height - requiredConfs;
  while (state.next <= safe) {
    const to = Math.min(state.next + 999, safe);
    let cursor;
    do {
      const page = await rpc('bbc_getLogs', {
        from_height: state.next,
        to_height: to,
        contract: vaultAddr,
        ...(cursor && { cursor }),
      });
      // Fail closed: if the node cannot serve some blocks' logs, those locks are missing,
      // not absent. Do not sign or advance the cursor past them; retry the range later.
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

/**
 * Fetches Burned logs with adaptive chunk halving on RPC range/result-limit errors.
 */
async function fetchBurnLogsChunked(client, fromBlock, toBlock, initialStep = 500) {
  let step = initialStep;
  let cur = fromBlock;
  const all = [];
  while (cur <= toBlock) {
    const end = Math.min(cur + step - 1, toBlock);
    try {
      const logs = await client.getContractEvents({
        address: TOKEN_ADDR,
        abi: WRAPPED_BBC_ABI,
        eventName: 'Burned',
        fromBlock: BigInt(cur),
        toBlock: BigInt(end),
      });
      all.push(...logs);
      cur = end + 1;
    } catch (err) {
      if (step <= 10) throw err;
      step = Math.max(10, Math.floor(step / 2));
    }
  }
  return all;
}

// Burns on Base become 80-byte BBC vault release payloads: burn_id[32] | bbc_to[32] | amount u128 LE.
async function pollBurns(client = evm) {
  if ((await client.getChainId()) !== EVM_CHAIN_ID) {
    throw new Error('EVM_RPC is on the wrong chain');
  }
  // Use L1-finalized block tag on Base so sequencer/L2 reorgs cannot reverse a burn.
  const { number } = await client.getBlock({ blockTag: 'finalized' });
  const finalizedHeight = Number(number);
  if (finalizedHeight < state.evmNext) return;

  // Small overlap window guarantees no missed logs across RPC lag; writes are idempotent by burnId.
  const scanFrom = Math.max(Number(env.EVM_START_BLOCK), state.evmNext - EVM_RESCAN_BLOCKS);
  const logs = await fetchBurnLogsChunked(client, scanFrom, finalizedHeight, 500);

  for (const log of logs) {
    const { args } = log;
    const expectedId = computeBurnId(args.burnNonce);
    if (args.burnId.toLowerCase() !== expectedId.toLowerCase()) {
      throw new Error('Burned event burnId mismatch for nonce ' + args.burnNonce);
    }
    const key = expectedId.toLowerCase();
    if (state.releases[key]) continue; // idempotent

    const le16 = Buffer.from(args.amount.toString(16).padStart(32, '0'), 'hex').reverse().toString('hex');
    state.releases[key] = {
      burnNonce: String(args.burnNonce),
      burnId: expectedId,
      txHash: log.transactionHash ?? null,
      logIndex: log.logIndex ?? null,
      blockNumber: log.blockNumber != null ? Number(log.blockNumber) : null,
      bbcTo: args.bbcTo,
      amount: String(args.amount),
      payload: expectedId + args.bbcTo.slice(2) + le16,
      submitted: false,
      attempts: 0,
    };
  }
  state.evmNext = finalizedHeight + 1;
  save();
}

// The vault refuses a second release of the same burn, so retrying is safe.
async function submit() {
  if (!env.RELEASE_CMD) return;
  for (const r of Object.values(state.releases).filter((x) => !x.submitted)) {
    // One failing release must not block the ones behind it.
    r.attempts = (r.attempts || 0) + 1;
    try {
      await run(env.RELEASE_CMD, [r.payload], { timeout: 120_000 });
      r.submitted = true;
      r.lastError = null;
      save();
    } catch (e) {
      r.lastError = e.message;
      save();
      console.error('release', r.burnNonce, e.message);
    }
  }
}

// Optional: collect peer signatures and submit claims on Base (disabled by default).
async function submitClaims(client = evm, wallet = evmWallet) {
  if (env.SUBMIT_CLAIMS !== '1') return;
  const peerUrls = (env.PEER_URLS || '').split(',').map((u) => u.trim()).filter(Boolean);
  const dryRun = env.DRY_RUN !== '0';
  const maxGasWei = BigInt(env.MAX_GAS_WEI || '5000000000000000');

  for (const claim of Object.values(state.claims)) {
    const sub = state.submissions[claim.claimId];
    if (sub?.status === 'confirmed' || sub?.status === 'already_claimed') continue;

    const sigs = [claim.signature];
    for (const url of peerUrls) {
      try {
        const r = await fetch(url.replace(/\/$/, '') + '/claims/' + claim.to);
        if (!r.ok) continue;
        const list = await r.json();
        const match = Array.isArray(list)
          ? list.find((c) => c.claimId === claim.claimId && c.signature)
          : null;
        if (match) sigs.push(match.signature);
      } catch {
        // Peer unavailable; continue with remaining peers.
      }
    }

    try {
      const res = await submitClaimTx({
        publicClient: client,
        walletClient: wallet,
        submitterAddress: account.address,
        tokenAddress: TOKEN_ADDR,
        evmChainId: EVM_CHAIN_ID,
        bbcChainId: BBC_CHAIN_ID,
        bbcVault: VAULT_HEX,
        claim,
        signatures: sigs,
        pending: sub,
        maxGasWei,
        dryRun,
      });
      state.submissions[claim.claimId] = { ...sub, ...res };
      save();
    } catch (e) {
      console.error('submitClaim', claim.claimId, e.message);
    }
  }
}

export { poll, pollBurns, submit, submitClaims, sign, state };

const isMain = process.argv[1] && import.meta.url === (await import('node:url')).pathToFileURL(process.argv[1]).href;
if (isMain) {
  // Users fetch their signatures here, then call claim() themselves (or via signature board).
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
        token: TOKEN_ADDR,
        vault: vaultAddr,
        vaultHex: VAULT_HEX,
        chainId: EVM_CHAIN_ID,
        bbcChainId: BBC_CHAIN_ID,
        scannedBbc: state.next,
        scannedEvm: state.evmNext,
        releases: Object.values(state.releases),
      }));
    }
    const who = req.url.split('/claims/')[1]?.toLowerCase();
    res.writeHead(200, { 'content-type': 'application/json', 'access-control-allow-origin': '*' });
    res.end(JSON.stringify(Object.values(state.claims).filter((c) => c.to.toLowerCase() === who)));
  }).listen(Number(env.PORT || 8787), env.HOST || '127.0.0.1'); // local only unless HOST is set

  for (;;) {
    // Each job fails on its own, so one outage does not stall the others.
    for (const job of [poll, pollBurns, submit, submitClaims]) {
      await job().catch((e) => console.error(job.name, e.message));
    }
    await new Promise((r) => setTimeout(r, 30_000));
  }
}
