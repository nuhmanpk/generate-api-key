/** Byte, text and encoding helpers. Web platform APIs only (no Buffer, no node:*). */

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

/**
 * UTF-8 encode. Strings of up to 64 UTF-16 units are encoded in JS (the native
 * TextEncoder call costs more than that); the loop always runs over the whole
 * string and falls back to TextEncoder only at the end if any unit was
 * non-ASCII, so timing reveals at most that one bit.
 */
export function utf8(s: string): Uint8Array {
  const n = s.length;
  if (n > 64) return encoder.encode(s);
  const out = new Uint8Array(n);
  let hi = 0;
  for (let i = 0; i < n; i++) {
    const c = s.charCodeAt(i);
    hi |= c;
    out[i] = c;
  }
  return hi < 0x80 ? out : encoder.encode(s);
}

/**
 * Decode ASCII byte codes to a string. ``latin1`` (windows-1252) is the identity
 * on ASCII; where a runtime lacks it, fall back to chunked ``fromCharCode``.
 */
const latin1: TextDecoder | null = (() => {
  try {
    return new TextDecoder("latin1");
  } catch {
    return null;
  }
})();

/** @internal ASCII codes (all < 0x80) to a string. */
export function asciiString(codes: Uint8Array): string {
  if (latin1) return latin1.decode(codes);
  let out = "";
  for (let i = 0; i < codes.length; i += 4096) out += String.fromCharCode.apply(null, codes.subarray(i, i + 4096) as unknown as number[]);
  return out;
}

/** Strict UTF-8 decode; throws on invalid input. */
export function fromUtf8(b: Uint8Array): string {
  return decoder.decode(b);
}

export function concat(...parts: Uint8Array[]): Uint8Array {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

const HEX: string[] = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));

export function toHex(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i++) s += HEX[b[i]!];
  return s;
}

export function fromHex(s: string): Uint8Array {
  const out = new Uint8Array(s.length >> 1);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  return out;
}

export function be32(n: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n >>> 0);
  return b;
}

export function be64(n: number | bigint): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n));
  return b;
}

const ASCII_RE = /^[\x00-\x7f]*$/;

/** True if every UTF-16 unit is < 0x80 (same as Python's ``str.isascii``). Not for secrets. */
export function isAscii(s: string): boolean {
  return ASCII_RE.test(s);
}

/** Number of Unicode code points (Python ``len(str)``). */
export function cpLength(s: string): number {
  let n = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
      const d = s.charCodeAt(i + 1);
      if (d >= 0xdc00 && d <= 0xdfff) i++;
    }
    n++;
  }
  return n;
}

/** Code-point aware slice (Python ``s[start:end]`` for non-negative/negative indexes). */
export function cpSlice(s: string, start: number, end?: number): string {
  if (isAscii(s)) return s.slice(start, end);
  return Array.from(s).slice(start, end).join("");
}

// ---------------------------------------------------------------------------
// base64 / base64url
// ---------------------------------------------------------------------------

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const DEC_URL = new Int16Array(128).fill(-1);
for (let i = 0; i < 64; i++) DEC_URL[B64URL.charCodeAt(i)] = i;

const ENC_STD = Uint8Array.from(B64, (c) => c.charCodeAt(0));
const ENC_URL = Uint8Array.from(B64URL, (c) => c.charCodeAt(0));

function encode64(b: Uint8Array, A: Uint8Array, pad: boolean): string {
  const full = b.length - (b.length % 3);
  const rest = b.length - full;
  const out = new Uint8Array((full / 3) * 4 + (rest ? (pad ? 4 : rest + 1) : 0));
  let o = 0;
  for (let i = 0; i < full; i += 3) {
    const n = (b[i]! << 16) | (b[i + 1]! << 8) | b[i + 2]!;
    out[o] = A[n >> 18]!;
    out[o + 1] = A[(n >> 12) & 63]!;
    out[o + 2] = A[(n >> 6) & 63]!;
    out[o + 3] = A[n & 63]!;
    o += 4;
  }
  if (rest) {
    const n = (b[full]! << 16) | (rest === 2 ? b[full + 1]! << 8 : 0);
    out[o++] = A[n >> 18]!;
    out[o++] = A[(n >> 12) & 63]!;
    if (rest === 2) out[o++] = A[(n >> 6) & 63]!;
    if (pad) while (o < out.length) out[o++] = 61; /* = */
  }
  return asciiString(out);
}

/** base64url without padding. */
export function b64url(b: Uint8Array): string {
  return encode64(b, ENC_URL, false);
}

/** Standard base64 with padding. */
export function b64std(b: Uint8Array): string {
  return encode64(b, ENC_STD, true);
}

/** Decode ``s[0:end]`` (no padding) or null; doesn't exit early on a bad character. */
function decodeUrl(s: string, end: number): Uint8Array | null {
  const rem = end % 4;
  if (rem === 1) return null;
  const out = new Uint8Array(((end * 3) >> 2) | 0);
  const D = DEC_URL;
  let o = 0;
  let i = 0;
  let bad = 0;
  const full = end - rem;
  for (; i < full; i += 4) {
    const c0 = s.charCodeAt(i), c1 = s.charCodeAt(i + 1), c2 = s.charCodeAt(i + 2), c3 = s.charCodeAt(i + 3);
    // Invalid characters map to -1 (sign bit); non-ASCII sets bits above 0x7f.
    const v0 = D[c0 & 127]!, v1 = D[c1 & 127]!, v2 = D[c2 & 127]!, v3 = D[c3 & 127]!;
    bad |= v0 | v1 | v2 | v3 | ((c0 | c1 | c2 | c3) & ~127);
    const n = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
    out[o] = n >> 16;
    out[o + 1] = n >> 8;
    out[o + 2] = n;
    o += 3;
  }
  if (rem) {
    const c0 = s.charCodeAt(i), c1 = s.charCodeAt(i + 1), c2 = rem === 3 ? s.charCodeAt(i + 2) : 65; /* A */
    const v0 = D[c0 & 127]!, v1 = D[c1 & 127]!, v2 = D[c2 & 127]!;
    bad |= v0 | v1 | v2 | ((c0 | c1 | c2) & ~127);
    const n = (v0 << 18) | (v1 << 12) | (v2 << 6);
    out[o++] = n >> 16;
    if (rem === 3) out[o++] = n >> 8;
  }
  if (bad < 0 || bad & ~127) return null;
  return out.subarray(0, o);
}

/**
 * Strict base64url decode. Accepts optional trailing ``=`` padding (like
 * Python's decoder after re-padding) and rejects every other non-alphabet
 * character. Returns null on invalid input.
 */
export function b64urlDecode(s: string): Uint8Array | null {
  let end = s.length;
  while (end > 0 && s.charCodeAt(end - 1) === 61 /* = */) end--;
  const pads = s.length - end;
  if (pads > 2) return null;
  if (pads && (end + pads) % 4 !== 0) return null;
  return decodeUrl(s, end);
}

/**
 * Canonical base64url decode for JWT segments (RFC 7515 §2, spec §10): only
 * ``A-Za-z0-9-_``, no padding, and the unused low bits of the last character
 * must be zero, so every byte string has exactly one accepted encoding (no
 * signature malleability). Returns null otherwise.
 */
export function b64urlDecodeStrict(s: string): Uint8Array | null {
  const out = decodeUrl(s, s.length);
  if (out === null) return null;
  const rem = s.length % 4;
  if (rem) {
    const last = DEC_URL[s.charCodeAt(s.length - 1) & 127]!;
    // 2 chars carry 1 byte (4 spare bits); 3 chars carry 2 bytes (2 spare bits).
    if (last & (rem === 2 ? 0x0f : 0x03)) return null;
  }
  return out;
}

// ---------------------------------------------------------------------------
// base32 (RFC 4648), matching Python's base64.b32encode / b32decode
// ---------------------------------------------------------------------------

const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/** base32 without padding. */
export function b32encode(b: Uint8Array): string {
  let out = "";
  let acc = 0;
  let bits = 0;
  for (const byte of b) {
    acc = (acc << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += B32[(acc >> bits) & 31];
    }
    acc &= (1 << bits) - 1;
  }
  if (bits > 0) out += B32[(acc << (5 - bits)) & 31];
  return out;
}

/**
 * Decode padded base32 exactly like Python's ``base64.b32decode`` (no casefold):
 * the length must be a multiple of 8, padding must be one of the valid amounts
 * and appear only at the end. Returns null on invalid input.
 */
export function b32decodePadded(s: string): Uint8Array | null {
  if (s.length % 8 !== 0) return null;
  let end = s.length;
  while (end > 0 && s[end - 1] === "=") end--;
  const pad = s.length - end;
  // Valid amounts of padding in the last quantum: 0, 1, 3, 4, 6.
  if (![0, 1, 3, 4, 6].includes(pad)) return null;
  const out: number[] = [];
  let acc = 0;
  let bits = 0;
  for (let i = 0; i < end; i++) {
    const v = B32.indexOf(s[i]!);
    if (v < 0) return null;
    acc = (acc << 5) | v;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((acc >> bits) & 0xff);
    }
    acc &= (1 << bits) - 1;
  }
  return Uint8Array.from(out);
}

// ---------------------------------------------------------------------------
// Constant-time comparison
// ---------------------------------------------------------------------------

/** Constant-time byte comparison (length leaks, contents don't). */
export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

/**
 * Constant-time string comparison that never throws (like Python's
 * ``utils.safe_equals``): compares UTF-8 bytes; non-strings are unequal.
 */
export function safeEquals(a: unknown, b: unknown): boolean {
  if (typeof a !== "string" || typeof b !== "string") return false;
  return bytesEqual(utf8(a), utf8(b));
}

// ---------------------------------------------------------------------------
// CRC-32 (zlib)
// ---------------------------------------------------------------------------

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

export function crc32(data: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < data.length; i++) c = CRC_TABLE[(c ^ data[i]!) & 0xff]! ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
