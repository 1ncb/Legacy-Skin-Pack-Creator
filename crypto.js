/*
 * Build DLC section: JavaScript port of the package-building part of
 * OpenOrbis LibOrbisPkg (https://github.com/OpenOrbis/LibOrbisPkg), which is
 * licensed LGPL-3.0. This port is therefore a derivative work and is also
 * released under the LGPL-3.0 with the upstream copyright and attribution kept.
 * The builder produces fake-signed additional-content packages for a jailbroken
 * PS4 console; nothing here is affiliated with Mojang, Microsoft or Sony.
 */
// ============================================================================
// crypto.js - pure-JS crypto for the PS4 skin-pack pkg builder.
// JS port of the relevant parts of LibOrbisPkg (Util/Crypto.cs, Util/XtsBlockTransform.cs,
// Util/MersenneTwister.cs), LGPL-3.0. Upstream: https://github.com/OpenOrbis/LibOrbisPkg
// SHA-256 / HMAC / AES-128(enc only) are implemented here because WebCrypto has no
// synchronous raw-block API and no AES-XTS; RSA uses native BigInt.
// ============================================================================
(function (global) {
'use strict';

// ---------------------------------------------------------------- SHA-256
const K256 = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]);

function sha256Init() {
  return new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                          0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
}

const W = new Uint32Array(64);

function sha256Block(state, p, off) {
  for (let i = 0; i < 16; i++) {
    W[i] = ((p[off + 4 * i] << 24) | (p[off + 4 * i + 1] << 16) |
            (p[off + 4 * i + 2] << 8) | p[off + 4 * i + 3]) >>> 0;
  }
  for (let i = 16; i < 64; i++) {
    const w15 = W[i - 15], w2 = W[i - 2];
    const s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
    const s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
    W[i] = (W[i - 16] + s0 + W[i - 7] + s1) | 0;
  }
  let a = state[0], b = state[1], c = state[2], d = state[3];
  let e = state[4], f = state[5], g = state[6], h = state[7];
  for (let i = 0; i < 64; i++) {
    const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
    const ch = (e & f) ^ (~e & g);
    const t1 = (h + S1 + ch + K256[i] + W[i]) | 0;
    const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
    const maj = (a & b) ^ (a & c) ^ (b & c);
    const t2 = (S0 + maj) | 0;
    h = g; g = f; f = e; e = (d + t1) | 0;
    d = c; c = b; b = a; a = (t1 + t2) | 0;
  }
  state[0] = (state[0] + a) | 0; state[1] = (state[1] + b) | 0;
  state[2] = (state[2] + c) | 0; state[3] = (state[3] + d) | 0;
  state[4] = (state[4] + e) | 0; state[5] = (state[5] + f) | 0;
  state[6] = (state[6] + g) | 0; state[7] = (state[7] + h) | 0;
}

// data: Uint8Array | Uint8Array[] (concatenated logically) ; returns Uint8Array(32)
function sha256(data) {
  const parts = Array.isArray(data) ? data : [data];
  let total = 0;
  for (const p of parts) total += p.length;
  // build a single padded buffer (sizes here are at most a few MB, so this is fine)
  const padded = new Uint8Array((total + 9 + 63) & ~63);
  let o = 0;
  for (const p of parts) { padded.set(p, o); o += p.length; }
  padded[o] = 0x80;
  const bitLen = total * 8;
  const dv = new DataView(padded.buffer);
  dv.setUint32(padded.length - 8, Math.floor(bitLen / 4294967296));
  dv.setUint32(padded.length - 4, bitLen >>> 0);
  const state = sha256Init();
  for (let i = 0; i < padded.length; i += 64) sha256Block(state, padded, i);
  const out = new Uint8Array(32);
  for (let i = 0; i < 8; i++) out[i * 4] = (state[i] >>> 24) & 0xff, out[i * 4 + 1] = (state[i] >>> 16) & 0xff,
    out[i * 4 + 2] = (state[i] >>> 8) & 0xff, out[i * 4 + 3] = state[i] & 0xff;
  return out;
}

function hmacSha256(key, data) {
  let k = key;
  if (k.length > 64) k = sha256(k);
  const ipad = new Uint8Array(64), opad = new Uint8Array(64);
  ipad.fill(0x36); opad.fill(0x5c);
  for (let i = 0; i < k.length; i++) { ipad[i] ^= k[i]; opad[i] ^= k[i]; }
  const inner = Array.isArray(data) ? data.concat([ipad]) : [ipad, data];
  // order: hash(ipad \u2026 data)
  const parts = Array.isArray(data) ? [ipad].concat(data) : [ipad, data];
  const innerHash = sha256(parts);
  return sha256([opad, innerHash]);
}

// ---------------------------------------------------------------- AES-128 (encrypt only)
const SBOX = new Uint8Array(256);
(function buildSbox() {
  function xtime(a) { return ((a << 1) ^ ((a & 0x80) ? 0x11b : 0)) & 0xff; }
  function mul(a, b) { let r = 0; while (b) { if (b & 1) r ^= a; a = xtime(a); b >>= 1; } return r & 0xff; }
  const inv = new Uint8Array(256);
  for (let a = 1; a < 256; a++)
    for (let b = 1; b < 256; b++)
      if (mul(a, b) === 1) { inv[a] = b; break; }
  function rotl8(x, n) { return ((x << n) | (x >>> (8 - n))) & 0xff; }
  for (let a = 0; a < 256; a++) {
    const b = inv[a];
    SBOX[a] = (b ^ rotl8(b, 1) ^ rotl8(b, 2) ^ rotl8(b, 3) ^ rotl8(b, 4) ^ 0x63) & 0xff;
  }
})();

function aes128KeySchedule(key /*16 bytes*/) {
  const rk = new Uint8Array(176);
  rk.set(key, 0);
  let rcon = 1;
  for (let i = 16; i < 176; i += 4) {
    let t0 = rk[i - 4], t1 = rk[i - 3], t2 = rk[i - 2], t3 = rk[i - 1];
    if (i % 16 === 0) {
      const tmp = t0;
      t0 = SBOX[t1] ^ rcon; t1 = SBOX[t2]; t2 = SBOX[t3]; t3 = SBOX[tmp];
      rcon = xtimeLocal(rcon);
    }
    rk[i] = rk[i - 16] ^ t0;
    rk[i + 1] = rk[i - 15] ^ t1;
    rk[i + 2] = rk[i - 14] ^ t2;
    rk[i + 3] = rk[i - 13] ^ t3;
  }
  return rk;
  function xtimeLocal(a) { return ((a << 1) ^ ((a & 0x80) ? 0x1b : 0)) & 0xff; }
}

function aes128EncryptBlock(rk, block, off, scratch) {
  // state: column-major like the standard: s[r][c] = block[c*4+r]
  const s = scratch || new Uint8Array(16);
  for (let i = 0; i < 16; i++) s[i] = block[off + i] ^ rk[i];
  const t = new Uint8Array(16);
  for (let round = 1; round <= 10; round++) {
    // SubBytes + ShiftRows (row r shifted left by r): s'[r][c] = S[s[r][(c + r) % 4]]
    for (let c = 0; c < 4; c++)
      for (let r = 0; r < 4; r++)
        t[c * 4 + r] = SBOX[s[((c + r) % 4) * 4 + r]];
    // MixColumns (skipped in final round) + AddRoundKey
    const k = round * 16;
    if (round < 10) {
      for (let c = 0; c < 4; c++) {
        const a0 = t[c * 4], a1 = t[c * 4 + 1], a2 = t[c * 4 + 2], a3 = t[c * 4 + 3];
        const x2 = (v) => ((v << 1) ^ ((v & 0x80) ? 0x1b : 0)) & 0xff;
        const a0x = x2(a0), a1x = x2(a1), a2x = x2(a2), a3x = x2(a3);
        s[c * 4]     = (a0x ^ a1 ^ a1x ^ a2 ^ a3) ^ rk[k + c * 4];
        s[c * 4 + 1] = (a0 ^ a1x ^ a2 ^ a2x ^ a3) ^ rk[k + c * 4 + 1];
        s[c * 4 + 2] = (a0 ^ a1 ^ a2x ^ a3 ^ a3x) ^ rk[k + c * 4 + 2];
        s[c * 4 + 3] = (a0x ^ a0 ^ a1 ^ a2 ^ a3x) ^ rk[k + c * 4 + 3];
      }
    } else {
      for (let i = 0; i < 16; i++) s[i] = t[i] ^ rk[k + i];
    }
  }
  for (let i = 0; i < 16; i++) block[off + i] = s[i];
}

// AES-128-CBC encrypt, no padding, in place (port of Crypto.AesCbcCfb128Encrypt)
function aesCbcEncryptInPlace(key, iv, buf) {
  const rk = aes128KeySchedule(key);
  const chain = new Uint8Array(iv);
  const scratch = new Uint8Array(16);
  for (let off = 0; off < buf.length; off += 16) {
    for (let i = 0; i < 16; i++) buf[off + i] ^= chain[i];
    aes128EncryptBlock(rk, buf, off, scratch);
    chain.set(buf.subarray(off, off + 16));
  }
}

// ---------------------------------------------------------------- AES-XTS-128 (XEX)
// Port of XtsBlockTransform.CryptSector (encrypt path).
function xtsEncryptSector(sector, off, len, sectorNum, dataRk, tweakRk, scratch) {
  const tweak = new Uint8Array(16);
  // u64 LE (avoid >>> which is mod-32 in JS)
  let sn = sectorNum;
  for (let i = 0; i < 8; i++) { tweak[i] = sn % 256; sn = Math.floor(sn / 256); }
  aes128EncryptBlock(tweakRk, tweak, 0, scratch);
  const blk = new Uint8Array(16);
  for (let p = off; p < off + len; p += 16) {
    for (let i = 0; i < 16; i++) blk[i] = sector[p + i] ^ tweak[i];
    aes128EncryptBlock(dataRk, blk, 0, scratch);
    for (let i = 0; i < 16; i++) sector[p + i] = blk[i] ^ tweak[i];
    // GF-multiply tweak by 2 (x ^ 0x87 reduction), same as the C# code
    let feedback = 0;
    for (let k = 0; k < 16; k++) {
      const tmp = tweak[k];
      tweak[k] = ((tmp << 1) | feedback) & 0xff;
      feedback = (tmp & 0x80) >> 7;
    }
    if (feedback) tweak[0] ^= 0x87;
  }
}

// ---------------------------------------------------------------- Mersenne Twister (port)
const MT_N = 624, MT_M = 397;
function mersenneTwister(seedArray) {
  const mt = new Uint32Array(MT_N);
  mt[0] = 0x12BD6AA;
  for (let mti = 1; mti < MT_N; mti++)
    mt[mti] = (mti + Math.imul(0x6C078965, (mt[mti - 1] ^ (mt[mti - 1] >>> 30)))) >>> 0;
  if (seedArray) {
    let stateIdx = 1, seedIdx = 0;
    for (let length = Math.max(MT_N, seedArray.length); length > 0; length--) {
      // mt[i] = (mt[i] ^ (uint)((mt[i-1] ^ (mt[i-1]>>30)) * 0x19660D)) + seed[i] + i
      mt[stateIdx] = ((mt[stateIdx] ^ Math.imul(mt[stateIdx - 1] ^ (mt[stateIdx - 1] >>> 30), 0x19660D))
                      + seedArray[seedIdx] + seedIdx) >>> 0;
      stateIdx++; seedIdx++;
      if (stateIdx >= MT_N) { mt[0] = mt[MT_N - 1]; stateIdx = 1; }
      if (seedIdx >= seedArray.length) seedIdx = 0;
    }
    for (let length = 0; length < MT_N - 1; length++) {
      // mt[i] = (mt[i] ^ (uint)((mt[i-1] ^ (mt[i-1]>>30)) * 0x5D588B65)) - i
      mt[stateIdx] = ((mt[stateIdx] ^ Math.imul(mt[stateIdx - 1] ^ (mt[stateIdx - 1] >>> 30), 0x5D588B65))
                      - stateIdx) >>> 0;
      stateIdx++;
      if (stateIdx >= MT_N) { mt[0] = mt[MT_N - 1]; stateIdx = 1; }
    }
    mt[0] = 0x80000000;
  }
  let mti = MT_N;
  const mag01 = [0, 0x9908b0df];
  function int32() {
    if (mti >= MT_N) {
      let kk;
      for (kk = 0; kk < MT_N - MT_M; kk++) {
        const y = (mt[kk] & 0x80000000) | (mt[kk + 1] & 0x7fffffff);
        mt[kk] = (mt[kk + MT_M] ^ ((y >>> 1) ^ mag01[y & 1])) >>> 0;
      }
      for (; kk < MT_N - 1; kk++) {
        const y = (mt[kk] & 0x80000000) | (mt[kk + 1] & 0x7fffffff);
        mt[kk] = (mt[kk + MT_M - MT_N] ^ ((y >>> 1) ^ mag01[y & 1])) >>> 0;
      }
      const y = (mt[MT_N - 1] & 0x80000000) | (mt[0] & 0x7fffffff);
      mt[MT_N - 1] = (mt[MT_M - 1] ^ ((y >>> 1) ^ mag01[y & 1])) >>> 0;
      mti = 0;
    }
    let y = mt[mti++];
    y = (y ^ ((y >>> 11) & 0x1FFFFF)) >>> 0;                        // Mask(21) = 0x1FFFFF
    y = (y ^ ((y << 7) & 0x9d2c5680)) >>> 0;
    y = (y ^ ((y << 15) & 0xefc60000)) >>> 0;
    y = (y ^ ((y >>> 18) & 0x3fff)) >>> 0;                          // Mask(14) = 0x3fff
    return y;
  }
  return { int32 };
}

// ---------------------------------------------------------------- RSA (BigInt, .NET semantics)
function hexToBytes(h) {
  const a = new Uint8Array(h.length / 2);
  for (let i = 0; i < a.length; i++) a[i] = parseInt(h.substr(i * 2, 2), 16);
  return a;
}
function bytesToBigIntBE(be) {
  let v = 0n;
  for (let i = 0; i < be.length; i++) v = (v << 8n) | BigInt(be[i]);
  return v;
}
// C# `new BigInteger(bytes.Reverse().ToArray())`: reversing the BE bytes and reading them
// as little-endian preserves the BE numeric value; the sign bit comes from the LAST byte
// of the LE array == be[0]. (For RSA2048EncryptKey the padded input starts 00 02, so the
// value is always positive; for arbitrary inputs the sign would matter.)
function bigIntegerFromReversedBE(be) {
  let v = bytesToBigIntBE(be);
  if (be[0] & 0x80) v -= (1n << BigInt(be.length * 8));
  return v;
}
function modPowBig(base, exp, mod) {
  // .NET BigInteger.ModPow with large operands returns |base|^exp mod mod
  // (verified empirically: negative and positive bases give identical results).
  let b = base < 0n ? -base : base;
  b %= mod;
  let r = 1n;
  while (exp > 0n) {
    if (exp & 1n) r = (r * b) % mod;
    exp >>= 1n;
    if (exp > 0n) b = (b * b) % mod;
  }
  return r;
}
// C# `ToByteArray().Take(256).Concat(zeros).Reverse()` for a BigInteger r
function bigIntegerTo256BE(r) {
  let le;
  if (r >= 0n) {
    const bitLen = r === 0n ? 0 : r.toString(2).length;
    const n = Math.max(1, Math.ceil((bitLen + 1) / 8));
    le = new Array(n).fill(0);
    let v = r;
    for (let i = 0; i < n; i++) { le[i] = Number(v & 0xffn); v >>= 8n; }
  } else {
    const m0 = -r;
    const bitLen = m0.toString(2).length;
    const n = Math.max(1, Math.ceil((bitLen + 1) / 8));
    let v = (1n << BigInt(8 * n)) - m0;
    le = new Array(n).fill(0);
    for (let i = 0; i < n; i++) { le[i] = Number(v & 0xffn); v >>= 8n; }
  }
  if (le.length > 256) le = le.slice(0, 256);
  while (le.length < 256) le.push(0);
  le.reverse();
  return new Uint8Array(le);
}
function modPow256BE(valueBE256, exp, modulusBE256) {
  const v = bigIntegerFromReversedBE(valueBE256);
  const m = bytesToBigIntBE(modulusBE256);   // C# appends a 0x00 byte -> positive
  const r = modPowBig(v, exp, m);
  return bigIntegerTo256BE(r);
}

// Port of Crypto.RSA2048EncryptKey (fake-signature / key-wrapping operation)
function rsa2048EncryptKey(modulus /*Uint8Array 256*/, hash /*Uint8Array 32*/) {
  const buffer = new Uint8Array(288);
  buffer.set(modulus, 0);
  buffer.set(hash, 256);
  const finalHash = sha256(sha256(buffer));
  const finalHashInts = new Array(8);
  for (let i = 0; i < 32; i += 4)
    finalHashInts[i / 4] = ((finalHash[i] << 24) | (finalHash[i + 1] << 16) |
                            (finalHash[i + 2] << 8) | finalHash[i + 3]) >>> 0;
  const mt = mersenneTwister(finalHashInts);
  const padded = new Uint8Array(256);
  padded[0] = 0; padded[1] = 2; padded[223] = 0;
  padded.set(hash, 224);
  const shaSource = new Uint8Array(48);
  let k = 2;
  while (k < 223) {
    let p = 0;
    for (let i = 0; i < 12; i++) {
      const v = mt.int32();
      shaSource[p++] = (v >>> 24) & 0xff; shaSource[p++] = (v >>> 16) & 0xff;
      shaSource[p++] = (v >>> 8) & 0xff; shaSource[p++] = v & 0xff;
    }
    const random = sha256(shaSource);
    for (let i = 0; i < 32 && k < 223; i++)
      if (random[i] !== 0) padded[k++] = random[i];
  }
  return modPow256BE(padded, 65537n, modulus);
}

// PKCS#1 v1.5 RS256 signature (port of Crypto.RSA2048SignSha256)
const SHA256_DIGESTINFO = new Uint8Array([
  0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20]);
function rsa2048SignSha256(hash, keyset) {
  const em = new Uint8Array(256);
  em[0] = 0x00; em[1] = 0x01;
  em.fill(0xff, 2, 204);                // PS: 202 bytes of FF
  em[204] = 0x00;                       // terminator
  em.set(SHA256_DIGESTINFO, 205);       // DigestInfo (19 bytes)
  em.set(hash, 224);                    // hash (32 bytes) -> ends at 256
  const n = bytesToBigIntBE(keyset.modulus);
  const d = bytesToBigIntBE(keyset.privateexponent);
  const emInt = bytesToBigIntBE(em);    // EM[0]=0x00 -> positive
  const sig = modPowBig(emInt, d, n);
  return bigIntegerTo256BE(sig);
}

// Port of Crypto.ComputeKeys
function computeKeys(contentId, passcode, index) {
  const data = new Uint8Array(96);
  const idx = new Uint8Array(4);
  idx[0] = (index >>> 24) & 0xff; idx[1] = (index >>> 16) & 0xff;
  idx[2] = (index >>> 8) & 0xff; idx[3] = index & 0xff;
  data.set(sha256(idx), 0);
  const cid = new Uint8Array(48);
  for (let i = 0; i < 36; i++) cid[i] = contentId.charCodeAt(i) & 0xff;
  data.set(sha256(cid), 32);
  for (let i = 0; i < 32; i++) data[64 + i] = passcode.charCodeAt(i) & 0xff;
  return sha256(data);
}

// PFS key derivation (Crypto.PfsGenCryptoKey / PfsGenEncKey / PfsGenSignKey)
function pfsGenCryptoKey(ekpfs, seed, index) {
  // note: BitConverter.GetBytes(index) is LITTLE-endian here (unlike ComputeKeys,
  // which reverses the bytes before hashing)
  const d = new Uint8Array(4 + seed.length);
  d[0] = index & 0xff; d[1] = (index >>> 8) & 0xff;
  d[2] = (index >>> 16) & 0xff; d[3] = (index >>> 24) & 0xff;
  d.set(seed, 4);
  return hmacSha256(ekpfs, d);
}
function pfsGenEncKey(ekpfs, seed) {
  const encKey = pfsGenCryptoKey(ekpfs, seed, 1);
  return { tweakKey: encKey.slice(0, 16), dataKey: encKey.slice(16, 32) };
}
function pfsGenSignKey(ekpfs, seed) { return pfsGenCryptoKey(ekpfs, seed, 2); }

const Crypto = {
  sha256, hmacSha256, aesCbcEncryptInPlace, aes128KeySchedule, aes128EncryptBlock,
  xtsEncryptSector, mersenneTwister, rsa2048EncryptKey, rsa2048SignSha256,
  computeKeys, pfsGenCryptoKey, pfsGenEncKey, pfsGenSignKey, hexToBytes, bytesToBigIntBE,
};

global.PkgCrypto = Crypto;
if (typeof module !== 'undefined') module.exports = Crypto;
})(typeof window !== 'undefined' ? window : globalThis);
