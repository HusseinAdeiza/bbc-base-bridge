#!/usr/bin/env node
// Read-only solvency monitor (review M-2): checks wBBC totalSupply on Base is not greater
// than the BBC held by the bridge vault. Never signs or sends anything.
//
// Env: BBC_RPC (default http://127.0.0.1:8645/rpc), VAULT (bech32m vault address),
//      EVM_RPC (Base RPC), TOKEN (WrappedBBC address),
//      BBC_CHAIN_ID (default 3149922305), BBC_GENESIS_ID (default mainnet genesis).
// Exit codes: 0 solvent, 1 insolvent (totalSupply > vault balance), 2 error/misconfiguration.
import { decodeBbcAddress } from '../relayer/bech32m.mjs';

const env = process.env;
const BBC_RPC = env.BBC_RPC || 'http://127.0.0.1:8645/rpc';
const MAINNET_CHAIN_ID = 3149922305;
const MAINNET_GENESIS = '738bb68601a098ef8b43da612ea0ffd414ddccbb2d5372c822780c050f2991bd';
const TIMEOUT_MS = Number(env.RPC_TIMEOUT_MS || 15_000);
const strip0x = (s) => String(s ?? '').replace(/^0x/i, '').toLowerCase();

async function post(url, body) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status} from ${new URL(url).host}`);
  const text = await res.text();
  if (text.length > 4 * 1024 * 1024) throw new Error('response too large');
  const j = JSON.parse(text);
  if (j.error) throw new Error(j.error.message || 'rpc error');
  return j.result;
}
const bbc = (method, params = {}) => post(BBC_RPC, { jsonrpc: '2.0', id: 1, method, params });
const evm = (method, params = []) => post(env.EVM_RPC, { jsonrpc: '2.0', id: 1, method, params });

async function main() {
  for (const k of ['VAULT', 'EVM_RPC', 'TOKEN']) if (!env[k]) throw new Error('missing env ' + k);
  if (!/^0x[0-9a-fA-F]{40}$/.test(env.TOKEN)) throw new Error('TOKEN must be a 0x EVM address');
  const vault = env.VAULT.trim().toLowerCase();
  decodeBbcAddress(vault); // validates bech32m

  const chainId = Number(env.BBC_CHAIN_ID || MAINNET_CHAIN_ID);
  const genesis = strip0x(env.BBC_GENESIS_ID || (chainId === MAINNET_CHAIN_ID ? MAINNET_GENESIS : ''));
  const info = await bbc('bbc_chainInfo');
  if (Number(info.chain_id) !== chainId) throw new Error('BBC_RPC chain_id mismatch');
  if (!genesis || strip0x(info.genesis_id) !== genesis) throw new Error('BBC_RPC genesis_id mismatch');

  const acct = await bbc('bbc_getAccount', { address: vault });
  const vaultBalance = BigInt(acct.balance);
  const supplyHex = await evm('eth_call', [{ to: env.TOKEN, data: '0x18160ddd' }, 'latest']);
  const totalSupply = BigInt(supplyHex);

  const out = {
    checkedAt: new Date().toISOString(),
    bbcBestHeight: info.best_height,
    vaultBalance: vaultBalance.toString(),
    wbbcTotalSupply: totalSupply.toString(),
    solvent: totalSupply <= vaultBalance,
  };
  console.log(JSON.stringify(out));
  if (!out.solvent) {
    console.error('ALERT: wBBC totalSupply exceeds the BBC vault balance');
    process.exit(1);
  }
}

main().catch((e) => {
  console.error('solvency check error:', e.message);
  process.exit(2);
});
