/**
 * The JS fast paths must be byte-identical to what they replace: SHA-1/SHA-256
 * and HMAC (sha.ts) against published vectors and against ``crypto.subtle``;
 * base64url, isAscii, utf8 and pyDumps against straightforward reference code.
 * Web Crypto only, so this also runs in the edge-runtime project.
 */

import { describe, expect, it } from "vitest";
import { b64std, b64url, b64urlDecode, b64urlDecodeStrict, isAscii, toHex, utf8 } from "../src/internal/bytes.js";
import { pyDumps } from "../src/internal/pyjson.js";
import { JsHmac, SHA1, SHA256, sha } from "../src/internal/sha.js";
import { JS_MAX, digest, hmac, hmacKey } from "../src/internal/webcrypto.js";

const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();
const hex = (s: string): Uint8Array => Uint8Array.from(s.match(/../g) ?? [], (h) => parseInt(h, 16));
const rnd = (n: number): Uint8Array<ArrayBuffer> => {
  const b = new Uint8Array(n);
  for (let i = 0; i < n; i += 65536) globalThis.crypto.getRandomValues(b.subarray(i, Math.min(n, i + 65536)));
  return b;
};

describe("sha.ts against published vectors", () => {
  it("FIPS 180-4 examples", () => {
    const abc = enc.encode("abc");
    const long = enc.encode("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq");
    expect(toHex(sha(SHA1, abc))).toBe("a9993e364706816aba3e25717850c26c9cd0d89d");
    expect(toHex(sha(SHA1, new Uint8Array()))).toBe("da39a3ee5e6b4b0d3255bfef95601890afd80709");
    expect(toHex(sha(SHA1, long))).toBe("84983e441c3bd26ebaae4aa1f95129e5e54670f1");
    expect(toHex(sha(SHA256, abc))).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    expect(toHex(sha(SHA256, new Uint8Array()))).toBe("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    expect(toHex(sha(SHA256, long))).toBe("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    const million = new Uint8Array(1_000_000).fill(0x61);
    expect(toHex(sha(SHA1, million))).toBe("34aa973cd4c4daa4f61eeb2bdbad27316534016f");
    expect(toHex(sha(SHA256, million))).toBe("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
  });
  it("RFC 4231 HMAC-SHA256", () => {
    const cases: [string, string, string][] = [
      ["0b".repeat(20), toHex(enc.encode("Hi There")), "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"],
      [toHex(enc.encode("Jefe")), toHex(enc.encode("what do ya want for nothing?")), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"],
      ["aa".repeat(20), "dd".repeat(50), "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"],
      ["0102030405060708090a0b0c0d0e0f10111213141516171819", "cd".repeat(50), "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"],
      ["aa".repeat(131), toHex(enc.encode("Test Using Larger Than Block-Size Key - Hash Key First")), "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"],
      [
        "aa".repeat(131),
        toHex(enc.encode("This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.")),
        "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
      ],
    ];
    for (const [k, d, want] of cases) expect(toHex(new JsHmac(SHA256, hex(k)).sign(hex(d)))).toBe(want);
  });
  it("RFC 2202 HMAC-SHA1", () => {
    const cases: [string, string, string][] = [
      ["0b".repeat(20), toHex(enc.encode("Hi There")), "b617318655057264e28bc0b6fb378c8ef146be00"],
      [toHex(enc.encode("Jefe")), toHex(enc.encode("what do ya want for nothing?")), "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"],
      ["aa".repeat(20), "dd".repeat(50), "125d7342b9ac11cd91a39af48aa17b4f63f175d3"],
      ["aa".repeat(80), toHex(enc.encode("Test Using Larger Than Block-Size Key - Hash Key First")), "aa4ae5e15272d00e95705637ce8a3b55ed402112"],
    ];
    for (const [k, d, want] of cases) expect(toHex(new JsHmac(SHA1, hex(k)).sign(hex(d)))).toBe(want);
  });
  it("destroy wipes key state", () => {
    const h = new JsHmac(SHA256, rnd(32));
    h.destroy();
    expect(h.raw.every((b) => b === 0)).toBe(true);
  });
});

describe("sha.ts / webcrypto wrappers match crypto.subtle", () => {
  it("random lengths across block boundaries and the JS_MAX cutoff", async () => {
    const lengths = [...Array.from({ length: 200 }, (_, i) => i), 447, 448, 511, 512, 513, JS_MAX - 1, JS_MAX, JS_MAX + 1, 2048, 5000];
    for (const len of lengths) {
      const data = rnd(len);
      for (const [name, algo] of [["SHA-1", SHA1], ["SHA-256", SHA256]] as const) {
        const want = toHex(new Uint8Array(await subtle.digest(name, data)));
        expect(toHex(sha(algo, data)), `${name} ${len}`).toBe(want);
        expect(toHex(await digest(name, data)), `digest ${name} ${len}`).toBe(want);
        const key = rnd((len * 7) % 150 + 1);
        const wk = await subtle.importKey("raw", key, { name: "HMAC", hash: name }, false, ["sign"]);
        const mac = toHex(new Uint8Array(await subtle.sign("HMAC", wk, data)));
        expect(toHex(new JsHmac(algo, key).sign(data)), `hmac ${name} ${len}`).toBe(mac);
        expect(toHex(await hmac(key, data, name)), `hmac() ${name} ${len}`).toBe(mac);
        expect(toHex(await hmac(key, data, name, true)), `cached ${name} ${len}`).toBe(mac);
        // The same cached key object, used below and above the cutoff.
        const k = await hmacKey(key, name, true);
        expect(toHex(await hmac(k, data)), `key obj ${name} ${len}`).toBe(mac);
      }
    }
  });
  it("SHA-384/512 still go through Web Crypto", async () => {
    const data = rnd(100);
    expect(toHex(await digest("SHA-512", data))).toBe(toHex(new Uint8Array(await subtle.digest("SHA-512", data))));
  });
});

// --- reference implementations (the code the fast paths replaced) ----------

const B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
function refEncode(b: Uint8Array, alphabet: string, pad: boolean): string {
  let out = "";
  let i = 0;
  for (; i + 2 < b.length; i += 3) {
    const n = (b[i]! << 16) | (b[i + 1]! << 8) | b[i + 2]!;
    out += alphabet[n >> 18]! + alphabet[(n >> 12) & 63]! + alphabet[(n >> 6) & 63]! + alphabet[n & 63]!;
  }
  const rest = b.length - i;
  if (rest === 1) out += alphabet[b[i]! >> 2]! + alphabet[(b[i]! & 3) << 4]! + (pad ? "==" : "");
  else if (rest === 2) out += alphabet[b[i]! >> 2]! + alphabet[((b[i]! & 3) << 4) | (b[i + 1]! >> 4)]! + alphabet[(b[i + 1]! & 15) << 2]! + (pad ? "=" : "");
  return out;
}
function refDecode(s: string): Uint8Array | null {
  let end = s.length;
  while (end > 0 && s[end - 1] === "=") end--;
  const pads = s.length - end;
  if (pads > 2 || (pads && (end + pads) % 4 !== 0) || end % 4 === 1) return null;
  const out: number[] = [];
  let acc = 0;
  let bits = 0;
  for (let i = 0; i < end; i++) {
    const v = B64URL.indexOf(s[i]!);
    if (v < 0) return null;
    acc = ((acc << 6) | v) & 0xffffff;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push((acc >> bits) & 0xff);
    }
  }
  return Uint8Array.from(out);
}
function refEscape(s: string): string {
  let out = '"';
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    const named: Record<number, string> = { 0x22: '\\"', 0x5c: "\\\\", 0x0a: "\\n", 0x0d: "\\r", 0x09: "\\t", 0x08: "\\b", 0x0c: "\\f" };
    if (named[c]) out += named[c];
    else if (c < 0x20 || c > 0x7e) out += "\\u" + c.toString(16).padStart(4, "0");
    else out += s[i];
  }
  return out + '"';
}

describe("encoding fast paths are equivalent", () => {
  const ALPH = B64URL + "=+/ .!éĀ€\ud800";
  const randStr = (n: number): string => Array.from(rnd(n), (b) => ALPH[b % ALPH.length]).join("");

  it("base64 / base64url encode", () => {
    for (let len = 0; len < 300; len++) {
      const b = rnd(len);
      expect(b64url(b)).toBe(refEncode(b, B64URL, false));
      expect(b64std(b)).toBe(refEncode(b, B64, true));
    }
    const big = rnd(20000);
    expect(b64url(big)).toBe(refEncode(big, B64URL, false));
  });
  it("base64url decode (lenient and strict)", () => {
    for (let i = 0; i < 20000; i++) {
      const s = i % 2 ? randStr(i % 23) : b64url(rnd(i % 40)) + "=".repeat(i % 3);
      const want = refDecode(s);
      expect(b64urlDecode(s), JSON.stringify(s)).toEqual(want);
      const strict = b64urlDecodeStrict(s);
      if (strict !== null) {
        // Strict accepts exactly the canonical, unpadded encodings.
        expect(strict).toEqual(want);
        expect(b64url(strict)).toBe(s);
      } else if (want !== null) expect(b64url(want) === s, JSON.stringify(s)).toBe(false);
    }
  });
  it("isAscii and utf8", () => {
    for (let i = 0; i < 5000; i++) {
      const s = randStr(i % 90);
      expect(isAscii(s)).toBe([...s].every((c) => c.charCodeAt(0) < 0x80));
      expect(utf8(s)).toEqual(enc.encode(s));
    }
    for (const s of ["", "a", "\u007f", "\u0080", "😀", "\udc00x", "x".repeat(64), "x".repeat(63) + "é", "x".repeat(65)]) expect(utf8(s)).toEqual(enc.encode(s));
  });
  it("pyDumps escapes every UTF-16 unit like before", () => {
    for (let c = 0; c < 0x10000; c++) {
      const s = String.fromCharCode(c);
      expect(pyDumps(s)).toBe(refEscape(s));
    }
    for (let i = 0; i < 2000; i++) {
      const s = randStr(i % 50) + (i % 3 ? "/\\\"\u007f\n" : "");
      expect(pyDumps(s)).toBe(refEscape(s));
    }
  });
});
