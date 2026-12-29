// BIP-350 bech32m encoder/decoder matching bbc-crypto/src/address.rs.
// Format: HRP ('bbc' | 'tbbc' | 'rbbc'), 33-byte payload = [0x00 (version), ...32-byte addr].
const CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const BECH32M_CONST = 0x2bc830a3;
const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
const ALLOWED_HRPS = new Set(['bbc', 'tbbc', 'rbbc']);

function polymod(values) {
  let chk = 1;
  for (const v of values) {
    const b = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) {
      if ((b >>> i) & 1) chk ^= GEN[i];
    }
  }
  return chk >>> 0;
}

function hrpExpand(hrp) {
  const ret = [];
  for (let i = 0; i < hrp.length; i++) ret.push(hrp.charCodeAt(i) >>> 5);
  ret.push(0);
  for (let i = 0; i < hrp.length; i++) ret.push(hrp.charCodeAt(i) & 31);
  return ret;
}

function convertBits(data, fromBits, toBits, pad) {
  let acc = 0;
  let bits = 0;
  const ret = [];
  const maxv = (1 << toBits) - 1;
  for (const value of data) {
    if (value < 0 || value >>> fromBits !== 0) throw new Error('bech32m: invalid value');
    acc = (acc << fromBits) | value;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      ret.push((acc >>> bits) & maxv);
    }
  }
  if (pad) {
    if (bits > 0) ret.push((acc << (toBits - bits)) & maxv);
  } else if (bits >= fromBits || ((acc << (toBits - bits)) & maxv) !== 0) {
    throw new Error('bech32m: invalid padding');
  }
  return ret;
}

export function encodeBbcAddress(hrp, hex32) {
  if (!ALLOWED_HRPS.has(hrp)) throw new Error('bech32m: invalid HRP ' + hrp);
  const clean = String(hex32).replace(/^0x/, '').toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(clean)) throw new Error('bech32m: expected 32-byte hex');
  const payload = [0, ...Buffer.from(clean, 'hex')];
  const words = convertBits(payload, 8, 5, true);
  const values = hrpExpand(hrp).concat(words, [0, 0, 0, 0, 0, 0]);
  const mod = (polymod(values) ^ BECH32M_CONST) >>> 0;
  const checksum = [];
  for (let i = 0; i < 6; i++) checksum.push((mod >>> (5 * (5 - i))) & 31);
  return hrp + '1' + words.concat(checksum).map((w) => CHARSET[w]).join('');
}

export function decodeBbcAddress(addr) {
  if (typeof addr !== 'string' || addr.length > 90) throw new Error('bech32m: invalid length');
  const lower = addr.trim().toLowerCase();
  const pos = lower.lastIndexOf('1');
  if (pos < 1 || pos + 7 > lower.length) throw new Error('bech32m: missing separator');
  const hrp = lower.slice(0, pos);
  if (!ALLOWED_HRPS.has(hrp)) throw new Error('bech32m: unsupported HRP ' + hrp);
  const data = [];
  for (let i = pos + 1; i < lower.length; i++) {
    const idx = CHARSET.indexOf(lower[i]);
    if (idx === -1) throw new Error('bech32m: invalid character');
    data.push(idx);
  }
  if (polymod(hrpExpand(hrp).concat(data)) !== BECH32M_CONST) {
    throw new Error('bech32m: bad checksum');
  }
  const bytes = convertBits(data.slice(0, -6), 5, 8, false);
  if (bytes.length !== 33 || bytes[0] !== 0) {
    throw new Error('bech32m: invalid BBC address version or length');
  }
  return {
    hrp,
    hex: '0x' + Buffer.from(bytes.slice(1)).toString('hex'),
  };
}
