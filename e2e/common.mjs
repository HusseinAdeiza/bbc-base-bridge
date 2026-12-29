import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const REGTEST_BBC_CHAIN_ID = 3149922307;
export const MAINNET_GENESIS = '738bb68601a098ef8b43da612ea0ffd414ddccbb2d5372c822780c050f2991bd';

export function assertE2eConditions(env = process.env) {
  if (env.SUBMIT_CLAIMS !== '0') throw new Error('SUBMIT_CLAIMS=0 must be set explicitly');
  if (Object.prototype.hasOwnProperty.call(env, 'RELEASE_CMD')) throw new Error('RELEASE_CMD must be unset for this e2e');
  if (env.ENABLE_RELEASE_CMD !== undefined && env.ENABLE_RELEASE_CMD !== '0') {
    throw new Error('ENABLE_RELEASE_CMD must be 0 or unset for this e2e');
  }
}

export function normalizeHex32(value, label) {
  if (typeof value !== 'string' || !/^(0x)?[0-9a-fA-F]{64}$/.test(value)) throw new Error(label + ' must be 32 bytes hex');
  const v = '0x' + value.replace(/^0x/, '').toLowerCase();
  if (/^0x0{64}$/.test(v)) throw new Error(label + ' must not be zero');
  return v;
}

export async function checkRegtestDeployment({ deploy, provider, token, env = process.env }) {
  if (!deploy || deploy.evm_chain_id !== 84532) throw new Error('sepolia-deploy.json is not Base Sepolia');
  if (deploy.bbc_chain_id !== REGTEST_BBC_CHAIN_ID) throw new Error('sepolia-deploy.json bbc_chain_id is not regtest 3149922307');
  const vault = normalizeHex32(deploy.vault_hex, 'deployment vault');
  const genesis = normalizeHex32(deploy.bbc_genesis_id, 'deployment genesis');
  if (genesis.slice(2) === MAINNET_GENESIS) throw new Error('refusing BBC mainnet genesis');

  if (BigInt(await provider.send('eth_chainId', [])) !== 84532n) throw new Error('RPC is not Base Sepolia');
  if (Number(await token.bbcChainId()) !== REGTEST_BBC_CHAIN_ID) throw new Error('deployed bbcChainId mismatch');
  if (String(await token.bbcVault()).toLowerCase() !== vault) throw new Error('deployed bbcVault mismatch');

  const res = await fetch(env.BBC_RPC || 'http://127.0.0.1:18995/rpc', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'bbc_chainInfo', params: {} }),
    signal: AbortSignal.timeout(15000),
    redirect: 'error',
  });
  if (!res.ok) throw new Error('BBC RPC HTTP ' + res.status);
  const body = await res.json();
  const info = body?.result;
  if (body?.error || !info) throw new Error('cannot read BBC regtest chain info');
  if (info.chain_id !== REGTEST_BBC_CHAIN_ID || info.network !== 'regtest') throw new Error('BBC node is not regtest chain 3149922307');
  if (normalizeHex32(info.genesis_id, 'BBC node genesis') !== genesis) throw new Error('genesis does not match the BBC regtest node');
}

export function readE2eSecret(file) {
  // Open without following a symlink and check the same descriptor that is read.
  const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile() || (st.mode & 0o7777) !== 0o600) {
      throw new Error('refusing ' + file + ': must be a regular file with mode 0600');
    }
    return fs.readFileSync(fd, 'utf8');
  } finally {
    fs.closeSync(fd);
  }
}

export function readE2eKeystore(ks, passwordFile) {
  const json = readE2eSecret(ks);
  const password = readE2eSecret(passwordFile).replace(/\r?\n$/, '');
  let parsed;
  try { parsed = JSON.parse(json); } catch { throw new Error('keystore must be an encrypted keystore'); }
  if (!parsed || typeof parsed !== 'object' || !(parsed.crypto || parsed.Crypto) || typeof (parsed.crypto || parsed.Crypto) !== 'object') {
    throw new Error('keystore must be an encrypted keystore');
  }
  return { json, password };
}

const self = fileURLToPath(import.meta.url);
if (process.argv[1] && path.resolve(process.argv[1]) === self) {
  try {
    assertE2eConditions();
    if (!fs.existsSync(path.join(path.dirname(self), 'sepolia-deploy.json'))) {
      throw new Error('e2e/sepolia-deploy.json not found');
    }
    const { createRequire } = await import('node:module');
    const require = createRequire(path.join(path.dirname(self), '../relayer/package.json'));
    const { JsonRpcProvider, Contract } = require('ethers');
    const deploy = JSON.parse(fs.readFileSync(path.join(path.dirname(self), 'sepolia-deploy.json'), 'utf8'));
    const provider = new JsonRpcProvider(process.env.BASE_SEPOLIA_RPC || 'https://sepolia.base.org', 84532, { staticNetwork: true });
    try {
      const token = new Contract(deploy.token, [
        'function bbcChainId() view returns (uint32)',
        'function bbcVault() view returns (bytes32)',
      ], provider);
      await checkRegtestDeployment({ deploy, provider, token });
      console.log('e2e preflight ok');
    } finally {
      provider.destroy();
    }
  } catch (e) {
    console.error(e.shortMessage || e.message);
    process.exitCode = 2;
  }
}
