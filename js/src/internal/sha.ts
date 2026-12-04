/**
 * Synchronous SHA-1 / SHA-256 (FIPS 180-4) and HMAC (RFC 2104) for small inputs.
 *
 * Web Crypto's async call costs ~10 us per digest, more than hashing a JWT in
 * JS, so inputs up to ``JS_MAX`` bytes (webcrypto.ts) are hashed here and larger
 * ones, SHA-384/512 and PBKDF2 stay on Web Crypto. Output is byte-identical:
 * test/sha.test.ts checks NIST / RFC 4231 / RFC 2202 vectors and fuzzes against
 * ``crypto.subtle``.
 *
 * Only 32-bit add/xor/rotate on Int32Array, with arrays indexed by round
 * counters: no secret-dependent branches or table lookups, so timing doesn't
 * depend on key or message contents (the only branch is on the public length).
 * Scratch buffers are module-level (single-threaded JS; everything here is
 * synchronous) and zeroed after each use.
 */

export interface ShaAlgo {
  readonly size: number; // digest bytes
  readonly words: number; // state words
  readonly iv: Int32Array;
  compress(s: Int32Array, d: Uint8Array, off: number): void;
}

const W = new Int32Array(80);

const K256 = Int32Array.from([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
  0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

export const SHA256: ShaAlgo = {
  size: 32,
  words: 8,
  iv: Int32Array.from([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]),
  compress(s, d, off) {
    const w = W;
    for (let i = 0; i < 16; i++, off += 4) w[i] = (d[off]! << 24) | (d[off + 1]! << 16) | (d[off + 2]! << 8) | d[off + 3]!;
    for (let i = 16; i < 64; i++) {
      const a = w[i - 15]!, b = w[i - 2]!;
      const s0 = ((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3);
      const s1 = ((b >>> 17) | (b << 15)) ^ ((b >>> 19) | (b << 13)) ^ (b >>> 10);
      w[i] = (w[i - 16]! + s0 + w[i - 7]! + s1) | 0;
    }
    let a = s[0]!, b = s[1]!, c = s[2]!, e = s[4]!, f = s[5]!, g = s[6]!, h = s[7]!, dd = s[3]!;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const t1 = (h + S1 + ((e & f) ^ (~e & g)) + K256[i]! + w[i]!) | 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const t2 = (S0 + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      h = g; g = f; f = e; e = (dd + t1) | 0; dd = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    s[0] = (s[0]! + a) | 0; s[1] = (s[1]! + b) | 0; s[2] = (s[2]! + c) | 0; s[3] = (s[3]! + dd) | 0;
    s[4] = (s[4]! + e) | 0; s[5] = (s[5]! + f) | 0; s[6] = (s[6]! + g) | 0; s[7] = (s[7]! + h) | 0;
  },
};

export const SHA1: ShaAlgo = {
  size: 20,
  words: 5,
  iv: Int32Array.from([0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0]),
  compress(s, d, off) {
    const w = W;
    for (let i = 0; i < 16; i++, off += 4) w[i] = (d[off]! << 24) | (d[off + 1]! << 16) | (d[off + 2]! << 8) | d[off + 3]!;
    for (let i = 16; i < 80; i++) {
      const x = w[i - 3]! ^ w[i - 8]! ^ w[i - 14]! ^ w[i - 16]!;
      w[i] = (x << 1) | (x >>> 31);
    }
    let a = s[0]!, b = s[1]!, c = s[2]!, dd = s[3]!, e = s[4]!;
    let i = 0;
    for (; i < 20; i++) {
      const t = (((a << 5) | (a >>> 27)) + ((b & c) | (~b & dd)) + e + 0x5a827999 + w[i]!) | 0;
      e = dd; dd = c; c = (b << 30) | (b >>> 2); b = a; a = t;
    }
    for (; i < 40; i++) {
      const t = (((a << 5) | (a >>> 27)) + (b ^ c ^ dd) + e + 0x6ed9eba1 + w[i]!) | 0;
      e = dd; dd = c; c = (b << 30) | (b >>> 2); b = a; a = t;
    }
    for (; i < 60; i++) {
      const t = (((a << 5) | (a >>> 27)) + ((b & c) | (b & dd) | (c & dd)) + e + 0x8f1bbcdc + w[i]!) | 0;
      e = dd; dd = c; c = (b << 30) | (b >>> 2); b = a; a = t;
    }
    for (; i < 80; i++) {
      const t = (((a << 5) | (a >>> 27)) + (b ^ c ^ dd) + e + 0xca62c1d6 + w[i]!) | 0;
      e = dd; dd = c; c = (b << 30) | (b >>> 2); b = a; a = t;
    }
    s[0] = (s[0]! + a) | 0; s[1] = (s[1]! + b) | 0; s[2] = (s[2]! + c) | 0; s[3] = (s[3]! + dd) | 0; s[4] = (s[4]! + e) | 0;
  },
};

const TAIL = new Uint8Array(128);

/** Continue hashing ``data`` from ``state`` (which already absorbed ``prefix`` bytes); returns the digest. */
function finish(algo: ShaAlgo, state: Int32Array, data: Uint8Array, prefix: number): Uint8Array {
  const s = state.slice();
  const n = data.length;
  let off = 0;
  for (; off + 64 <= n; off += 64) algo.compress(s, data, off);
  const rest = n - off;
  const tail = TAIL;
  tail.fill(0);
  tail.set(data.subarray(off), 0);
  tail[rest] = 0x80;
  const blocks = rest < 56 ? 1 : 2;
  const end = blocks * 64;
  const bits = (prefix + n) * 8;
  // 64-bit big-endian bit length (inputs < 2^53 bits)
  const hi = Math.floor(bits / 0x100000000);
  tail[end - 8] = hi >>> 24; tail[end - 7] = hi >>> 16; tail[end - 6] = hi >>> 8; tail[end - 5] = hi;
  tail[end - 4] = bits >>> 24; tail[end - 3] = bits >>> 16; tail[end - 2] = bits >>> 8; tail[end - 1] = bits;
  algo.compress(s, tail, 0);
  if (blocks === 2) algo.compress(s, tail, 64);
  tail.fill(0);
  W.fill(0);
  const out = new Uint8Array(algo.size);
  for (let i = 0; i < algo.words; i++) {
    const v = s[i]!;
    out[4 * i] = v >>> 24; out[4 * i + 1] = v >>> 16; out[4 * i + 2] = v >>> 8; out[4 * i + 3] = v;
  }
  s.fill(0);
  return out;
}

export function sha(algo: ShaAlgo, data: Uint8Array): Uint8Array {
  return finish(algo, algo.iv, data, 0);
}

/** HMAC with precomputed inner/outer states: two compressions saved per call. */
export class JsHmac {
  private readonly inner: Int32Array;
  private readonly outer: Int32Array;
  /** Raw key, kept only so large inputs can go to Web Crypto (native beats JS above ~1-2 KB). */
  readonly raw: Uint8Array;
  big: Promise<CryptoKey> | null = null;
  constructor(readonly algo: ShaAlgo, key: Uint8Array) {
    this.raw = key.slice();
    const block = new Uint8Array(64);
    if (key.length > 64) {
      const hashed = sha(algo, key);
      block.set(hashed);
      hashed.fill(0);
    } else block.set(key);
    this.inner = algo.iv.slice();
    this.outer = algo.iv.slice();
    for (let i = 0; i < 64; i++) block[i] = block[i]! ^ 0x36;
    algo.compress(this.inner, block, 0);
    for (let i = 0; i < 64; i++) block[i] = block[i]! ^ 0x36 ^ 0x5c;
    algo.compress(this.outer, block, 0);
    block.fill(0);
    W.fill(0);
  }
  sign(data: Uint8Array): Uint8Array {
    const ih = finish(this.algo, this.inner, data, 64);
    const out = finish(this.algo, this.outer, ih, 64);
    ih.fill(0);
    return out;
  }
  /**
   * Overwrite key-equivalent state. Only for keys owned by one call (user TOTP
   * secrets); cached keys may be in use by a concurrent caller, so they are
   * left to the garbage collector.
   */
  destroy(): void {
    this.inner.fill(0);
    this.outer.fill(0);
    this.raw.fill(0);
  }
}
