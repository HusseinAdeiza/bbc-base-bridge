// One relayer per operator, each with its own key and its own BBC node.
// Security hardening: HoS M-1 (range-level log buffering before signing), M-3 (encrypted V3
// keystore support with 0600 check), M-4 (bech32m VAULT <-> VAULT_HEX verification),
// M-5 (HTTP timeouts + status checks), L-5 (fsync state save, cached static assets, 404, bounded /status).
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { execFile, execFileSync } from 'node:child_process';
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
import { Wallet } from 'ethers';
import { decodeBbcAddress } from './bech32m.mjs';
import {
  WRAPPED_BBC_ABI,
  EIP712_TYPES,
  claimDomain,
  claimMessage,
  submitClaimTx,
} from './evm-submitter.mjs';

const env = process.env;
// BR1-2: BBC_CHAIN_ID and BBC_GENESIS_ID are required; there is no mainnet default.
for (const k of ['BBC_RPC', 'BBC_CHAIN_ID', 'BBC_GENESIS_ID', 'VAULT', 'VAULT_HEX', 'TOKEN', 'EVM_CHAIN_ID', 'START_HEIGHT', 'EVM_RPC', 'EVM_START_BLOCK']) {
  if (!env[k]) throw new Error('missing env ' + k);
}
// BR1-4 / M-3: keystore only. A plaintext OPERATOR_KEY is refused unless the explicit
// test-only flag ALLOW_PLAINTEXT_OPERATOR_KEY=1 is set.
const keystoreConfigured = Boolean(env.OPERATOR_KEYSTORE_FILE && env.OPERATOR_KEYSTORE_PASSWORD_FILE);
if (env.OPERATOR_KEY && env.ALLOW_PLAINTEXT_OPERATOR_KEY !== '1') {
  throw new Error('refusing plaintext OPERATOR_KEY: use OPERATOR_KEYSTORE_FILE + OPERATOR_KEYSTORE_PASSWORD_FILE (ALLOW_PLAINTEXT_OPERATOR_KEY=1 is for local tests only)');
}
if (!keystoreConfigured && !(env.OPERATOR_KEY && env.ALLOW_PLAINTEXT_OPERATOR_KEY === '1')) {
  throw new Error('missing operator key: set OPERATOR_KEYSTORE_FILE + OPERATOR_KEYSTORE_PASSWORD_FILE');
}

const LOCKED_TOPIC = Buffer.from('VaultLocked').toString('hex').padEnd(64, '0');
const BBC_CHAIN_ID = Number(env.BBC_CHAIN_ID);
// BR1-6: BBC chain id -> bech32m HRP (bbc-types params.rs, bbc-crypto address.rs).
const HRP_BY_BBC_CHAIN_ID = { 3149922305: 'bbc', 3149922306: 'tbbc', 3149922307: 'rbbc' };
const EXPECTED_HRP = HRP_BY_BBC_CHAIN_ID[BBC_CHAIN_ID];
if (!EXPECTED_HRP) throw new Error('BBC_CHAIN_ID must be 3149922305 (mainnet), 3149922306 (testnet) or 3149922307 (regtest)');
const BBC_GENESIS_ID = strip0xSafe(env.BBC_GENESIS_ID);
if (!/^[0-9a-f]{64}$/.test(BBC_GENESIS_ID)) throw new Error('BBC_GENESIS_ID must be 64 hex chars');
function strip0xSafe(v) { return String(v ?? '').replace(/^0x/, '').toLowerCase(); }
const BBC_MIN_CONFIRMATIONS = Math.max(120, Number(env.BBC_MIN_CONFIRMATIONS || 120));
const EVM_CHAIN_ID = Number(env.EVM_CHAIN_ID);
const TOKEN_ADDR = getAddress(env.TOKEN);
const MAX_BURN = 100n * 10n ** 18n; // must equal WrappedBBC.MAX_BURN and vault MAX_RELEASE
const EVM_RESCAN_BLOCKS = Math.max(0, Number(env.EVM_RESCAN_BLOCKS || 5));
const RPC_TIMEOUT_MS = Number(env.RPC_TIMEOUT_MS || 15_000);

// M-4: Decode VAULT bech32m at startup and verify it matches VAULT_HEX.
const vaultAddr = env.VAULT.trim().toLowerCase();
if (!/^0x[0-9a-fA-F]{64}$/.test(env.VAULT_HEX)) throw new Error('VAULT_HEX must be 0x + 64 hex chars');
const VAULT_HEX = env.VAULT_HEX.toLowerCase();
const decodedVault = decodeBbcAddress(vaultAddr);
if (decodedVault.hex !== VAULT_HEX) {
  throw new Error('VAULT bech32m payload does not match VAULT_HEX');
}
// BR1-6: the VAULT prefix must match the configured BBC network.
if (decodedVault.hrp !== EXPECTED_HRP) {
  throw new Error('VAULT prefix ' + decodedVault.hrp + ' does not match BBC_CHAIN_ID ' + BBC_CHAIN_ID + ' (expected ' + EXPECTED_HRP + '1...)');
}

// M-3: Prefer encrypted V3 keystore with 0600 permission check; fallback to OPERATOR_KEY for tests.
// BR1-4 / M-3: Windows has no POSIX mode bits. Check the ACL instead: only the current
// user, SYSTEM and Administrators may appear. Fails closed if icacls cannot be read.
export function windowsAclIsPrivate(icaclsOutput, filePath, username) {
  const allowed = new Set(['nt authority\\system', 'builtin\\administrators', String(username).toLowerCase()]);
  const lines = String(icaclsOutput).split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  let entries = 0;
  for (let line of lines) {
    if (line.toLowerCase().startsWith(String(filePath).toLowerCase())) line = line.slice(String(filePath).length).trim();
    if (/successfully processed/i.test(line)) continue;
    const m = line.match(/^(.+?):\(/);
    if (!m) continue;
    entries++;
    if (!allowed.has(m[1].trim().toLowerCase())) return false;
  }
  return entries > 0;
}

function checkMode0600(filePath) {
  if (process.platform === 'win32') {
    let out;
    try {
      out = execFileSync('icacls', [filePath], { encoding: 'utf8', timeout: 15_000 });
    } catch {
      throw new Error('cannot read Windows ACL for ' + filePath + '; refusing to load key material');
    }
    const user = (process.env.USERDOMAIN ? process.env.USERDOMAIN + '\\' : '') + (process.env.USERNAME || '');
    if (!windowsAclIsPrivate(out, filePath, user)) {
      throw new Error('refusing insecure Windows ACL on ' + filePath + ' (only the owner, SYSTEM and Administrators may have access)');
    }
    return;
  }
  const st = fs.statSync(filePath);
  if ((st.mode & 0o077) !== 0) {
    throw new Error('refusing insecure permissions on ' + filePath + ' (must be 0600)');
  }
}

function loadOperatorAccount() {
  if (keystoreConfigured) {
    checkMode0600(env.OPERATOR_KEYSTORE_FILE);
    checkMode0600(env.OPERATOR_KEYSTORE_PASSWORD_FILE);
    const json = fs.readFileSync(env.OPERATOR_KEYSTORE_FILE, 'utf8');
    const pass = fs.readFileSync(env.OPERATOR_KEYSTORE_PASSWORD_FILE, 'utf8').replace(/\r?\n$/, '');
    const wallet = Wallet.fromEncryptedJsonSync(json, pass);
    return privateKeyToAccount(wallet.privateKey);
  }
  return privateKeyToAccount(env.OPERATOR_KEY);
}

const strip0x = (s) => String(s ?? '').replace(/^0x/, '').toLowerCase();
const account = loadOperatorAccount();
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

// L-5: Atomic write with fsync before rename to survive power loss on operator hosts.
const save = () => {
  const tmp = file + '.tmp';
  const fd = fs.openSync(tmp, 'w', 0o600);
  try {
    fs.writeSync(fd, JSON.stringify(state, null, 2));
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmp, file);
  // L-5: fsync the directory so the rename itself survives power loss (POSIX only).
  if (process.platform !== 'win32') {
    const dir = path.dirname(path.resolve(file));
    const dfd = fs.openSync(dir, 'r');
    try { fs.fsyncSync(dfd); } finally { fs.closeSync(dfd); }
  }
};

// Multi-RPC fallback transport for Base.
const evmUrls = env.EVM_RPC.split(',').map((u) => u.trim()).filter(Boolean);
const evmTransport = evmUrls.length > 1
  ? fallback(evmUrls.map((u) => evmHttp(u, { timeout: RPC_TIMEOUT_MS })))
  : evmHttp(evmUrls[0], { timeout: RPC_TIMEOUT_MS });
const evm = createPublicClient({ transport: evmTransport });
const evmWallet = createWalletClient({ account, transport: evmTransport });
const run = promisify(execFile);

const RPC_MAX_BYTES = Number(env.RPC_MAX_BYTES || 4 * 1024 * 1024);
const PEER_MAX_BYTES = Number(env.PEER_MAX_BYTES || 64 * 1024);

// BR1-7 / M-5: read a response body with a hard byte cap, checking Content-Length first
// and counting streamed bytes (a missing or lying Content-Length cannot bypass the cap).
export async function readJsonBounded(res, maxBytes) {
  const declared = Number(res.headers?.get?.('content-length'));
  if (Number.isFinite(declared) && declared > maxBytes) throw new Error('response too large: ' + declared + ' > ' + maxBytes);
  if (!res.body || typeof res.body.getReader !== 'function') {
    const text = await res.text();
    if (Buffer.byteLength(text) > maxBytes) throw new Error('response too large');
    return JSON.parse(text);
  }
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => {});
      throw new Error('response too large: > ' + maxBytes);
    }
    chunks.push(Buffer.from(value));
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

// M-5: Enforce HTTP status check and AbortSignal.timeout on every BBC RPC call.
async function rpc(method, params = {}) {
  const res = await fetch(env.BBC_RPC, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    signal: AbortSignal.timeout(RPC_TIMEOUT_MS),
  });
  if (res.ok === false) throw new Error('BBC RPC HTTP ' + res.status);
  const body = await readJsonBounded(res, RPC_MAX_BYTES);
  if (body.error) throw new Error(body.error.message);
  return body.result;
}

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

async function sign(log, target = state.claims) {
  const d = Buffer.from(strip0x(log.data), 'hex');
  if (typeof log.contract !== 'string' || log.contract.toLowerCase() !== vaultAddr) return;
  if (strip0x(log.topic) !== LOCKED_TOPIC || d.length !== 76) return;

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

  if (state.claims[claimId] || target[claimId]) return;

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

  target[claimId] = { ...claim, signer: account.address, signature };
}

async function poll() {
  const info = await rpc('bbc_chainInfo');
  // BR1-2: fail closed when the node omits either field or either differs.
  if (!info || info.chain_id === undefined || info.chain_id === null) throw new Error('BBC_RPC chain_id missing');
  if (Number(info.chain_id) !== BBC_CHAIN_ID) {
    throw new Error('BBC_RPC chain_id mismatch: got ' + info.chain_id + ', expected ' + BBC_CHAIN_ID);
  }
  if (typeof info.genesis_id !== 'string' || !/^(0x)?[0-9a-fA-F]{64}$/.test(info.genesis_id)) {
    throw new Error('BBC_RPC genesis_id missing or malformed');
  }
  if (strip0x(info.genesis_id) !== BBC_GENESIS_ID) throw new Error('BBC_RPC genesis_id mismatch');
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
    // M-1: Buffer ALL pages for [state.next, to] before signing/committing any claim.
    // If a later page reports unavailable_blocks, zero signatures from earlier pages leak.
    const rangeLogs = [];
    let cursor;
    do {
      const page = await rpc('bbc_getLogs', {
        from_height: state.next,
        to_height: to,
        contract: vaultAddr,
        ...(cursor && { cursor }),
      });
      if (!page || !Array.isArray(page.items)) throw new Error('bbc_getLogs: malformed page');
      const missing = page.unavailable_blocks ?? page.unavailable_heights;
      if (missing !== undefined && (!Array.isArray(missing) || missing.length)) {
        throw new Error('node is missing logs (unavailable_blocks); not advancing, use an archive node');
      }
      rangeLogs.push(...page.items);
      cursor = page.next_cursor;
    } while (cursor);

    // BR1-5: sign into a temporary map and merge only after every log in the range
    // succeeded, so a malformed log mid-range leaves nothing visible in state.claims.
    const staged = {};
    for (const log of rangeLogs) await sign(log, staged);
    Object.assign(state.claims, staged);
    state.next = to + 1;
    save();
  }
}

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

async function pollBurns(client = evm) {
  if ((await client.getChainId()) !== EVM_CHAIN_ID) {
    throw new Error('EVM_RPC is on the wrong chain');
  }
  const { number } = await client.getBlock({ blockTag: 'finalized' });
  const finalizedHeight = Number(number);
  if (finalizedHeight < state.evmNext) return;

  const scanFrom = Math.max(Number(env.EVM_START_BLOCK), state.evmNext - EVM_RESCAN_BLOCKS);
  const logs = await fetchBurnLogsChunked(client, scanFrom, finalizedHeight, 500);

  for (const log of logs) {
    const { args } = log;
    const expectedId = computeBurnId(args.burnNonce);
    if (args.burnId.toLowerCase() !== expectedId.toLowerCase()) {
      throw new Error('Burned event burnId mismatch for nonce ' + args.burnNonce);
    }
    const key = expectedId.toLowerCase();
    if (state.releases[key]) continue;
    // L-6: only amounts the vault can release (0 < amount <= MAX_BURN = 100 BBC, fits u128).
    if (typeof args.amount !== 'bigint' || args.amount <= 0n || args.amount > MAX_BURN) {
      console.error('ignoring Burned log with out-of-range amount for nonce ' + args.burnNonce);
      continue;
    }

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

let warnedRelease = false;
async function submit() {
  if (!env.RELEASE_CMD) return;
  // H-1: the current signer exits 0 before inclusion is confirmed, so releases stay
  // disabled until the BBC-side H-1 fix has passed review and ENABLE_RELEASE_CMD=1 is set.
  if (env.ENABLE_RELEASE_CMD !== '1') {
    if (!warnedRelease) console.warn('RELEASE_CMD is set but disabled (H-1): set ENABLE_RELEASE_CMD=1 only after the BBC-side H-1 fix passes review');
    warnedRelease = true;
    return;
  }
  for (const r of Object.values(state.releases).filter((x) => !x.submitted)) {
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
        const r = await fetch(url.replace(/\/$/, '') + '/claims/' + claim.to, {
          signal: AbortSignal.timeout(RPC_TIMEOUT_MS),
        });
        if (!r.ok) continue;
        const list = await readJsonBounded(r, PEER_MAX_BYTES);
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
        persist: async (rec) => {
          if (rec === null) delete state.submissions[claim.claimId];
          else state.submissions[claim.claimId] = rec;
          save();
        },
      });
      if (res.status === 'reverted') delete state.submissions[claim.claimId];
      else state.submissions[claim.claimId] = { ...state.submissions[claim.claimId], ...res };
      save();
    } catch (e) {
      console.error('submitClaim', claim.claimId, e.message);
    }
  }
}

export { poll, pollBurns, submit, submitClaims, sign, state };

// Legacy relayer endpoints: /status is same-origin only. /claims may be read cross-origin
// only by these exact origins. Never send wildcard CORS or allow credentials.
const LEGACY_CORS_ORIGINS = new Set(['https://bridge.blazarforce.net', 'https://nft.blazarforce.net']);
const LEGACY_DEV_CORS = env.RELAYER_DEV_CORS === '1' && EVM_CHAIN_ID !== 8453 && BBC_CHAIN_ID !== 3149922305;

export function legacyCorsHeaders(urlPath, origin, devCors = LEGACY_DEV_CORS) {
  const headers = { 'content-type': 'application/json', vary: 'Origin' };
  if (!urlPath.startsWith('/claims/') || typeof origin !== 'string') return headers;
  let allowed = LEGACY_CORS_ORIGINS.has(origin);
  if (!allowed && devCors) {
    const m = /^http:\/\/(?:localhost|127\.0\.0\.1)(?::([1-9][0-9]{0,4}))?$/.exec(origin);
    allowed = Boolean(m && (!m[1] || Number(m[1]) <= 65535));
  }
  if (allowed) headers['access-control-allow-origin'] = origin;
  return headers;
}

const isMain = process.argv[1] && import.meta.url === (await import('node:url')).pathToFileURL(process.argv[1]).href;
if (isMain) {
  // L-5: Cache static assets in memory at startup.
  const cachedHtml = fs.readFileSync(new URL('../web/index.html', import.meta.url));
  const cachedEthers = fs.readFileSync(new URL('./node_modules/ethers/dist/ethers.umd.min.js', import.meta.url));

  http.createServer((req, res) => {
    res.setHeader('x-frame-options', 'DENY');
    res.setHeader('x-content-type-options', 'nosniff');
    const urlPath = (req.url || '/').split('?')[0];
    if (req.method !== 'GET') {
      res.writeHead(405, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ error: 'method not allowed' }));
    }
    if (urlPath === '/ethers.js') {
      res.writeHead(200, { 'content-type': 'text/javascript; charset=utf-8' });
      return res.end(cachedEthers);
    }
    if (urlPath === '/' || urlPath === '/index.html') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      return res.end(cachedHtml);
    }
    if (urlPath === '/status') {
      const allReleases = Object.values(state.releases);
      res.writeHead(200, legacyCorsHeaders(urlPath, req.headers.origin));
      return res.end(JSON.stringify({
        token: TOKEN_ADDR,
        vault: vaultAddr,
        vaultHex: VAULT_HEX,
        chainId: EVM_CHAIN_ID,
        bbcChainId: BBC_CHAIN_ID,
        scannedBbc: state.next,
        scannedEvm: state.evmNext,
        totalReleases: allReleases.length,
        recentReleases: allReleases.slice(-50),
      }));
    }
    if (urlPath.startsWith('/claims/')) {
      const who = urlPath.slice('/claims/'.length).toLowerCase();
      if (!/^0x[0-9a-f]{40}$/.test(who)) {
        res.writeHead(400, legacyCorsHeaders(urlPath, req.headers.origin));
        return res.end(JSON.stringify({ error: 'invalid evm address' }));
      }
      res.writeHead(200, legacyCorsHeaders(urlPath, req.headers.origin));
      return res.end(JSON.stringify(Object.values(state.claims).filter((c) => c.to.toLowerCase() === who)));
    }
    res.writeHead(404, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ error: 'not found' }));
  }).listen(Number(env.PORT || 8787), env.HOST || '127.0.0.1');

  for (;;) {
    for (const job of [poll, pollBurns, submit, submitClaims]) {
      await job().catch((e) => console.error(job.name, e.message));
    }
    await new Promise((r) => setTimeout(r, 30_000));
  }
}
