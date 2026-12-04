/**
 * Verifier hardening (spec v3), mirroring python/tests: crit, non-finite
 * numbers, canonical base64url, public keys as HMAC secrets, aud/iat, RSA size
 * and JWK use/alg/key_ops, option validation, PBKDF2 iteration parsing,
 * explicit typing. Tokens the library refuses to make are forged with raw Web Crypto.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import * as g from "../src/index.js";
import { b64urlDecode, b64urlDecodeStrict } from "../src/internal/bytes.js";

const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();
const SECRET = "hardening-secret-0123456789";

function b64u(b: Uint8Array | string): string {
  const bytes = typeof b === "string" ? enc.encode(b) : b;
  let bin = "";
  for (const x of bytes) bin += String.fromCharCode(x);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** HS256 JWT over raw header/payload JSON text (lets tests use 1e400, crit, odd typ...). */
async function hs256(headerJson: string, payloadJson: string, secret = SECRET): Promise<string> {
  const input = `${b64u(headerJson)}.${b64u(payloadJson)}`;
  const key = await subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return `${input}.${b64u(new Uint8Array(await subtle.sign("HMAC", key, enc.encode(input))))}`;
}
const HEAD = '{"alg":"HS256","typ":"JWT"}';

/** Signed token (spec §9) over raw payload JSON text. */
async function signedToken(payloadJson: string, secret = SECRET): Promise<string> {
  const body = b64u(payloadJson);
  const key = await subtle.importKey("raw", new Uint8Array(await g.subkey(secret, "token")), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return `${body}.${b64u(new Uint8Array(await subtle.sign("HMAC", key, enc.encode(body))))}`;
}

afterEach(() => vi.useRealTimers());

describe("S1: oversized and deeply nested tokens return null", () => {
  it("nested header JSON never throws", async () => {
    const evil = `${b64u("[".repeat(5000))}.e30.AAAA`;
    expect(await g.decodeJwt(evil, SECRET)).toBeNull();
    expect(await g.decodeJwtJwks(evil, { keys: [] })).toBeNull();
    const deep = `${b64u(HEAD)}.${b64u("[".repeat(5000))}.AAAA`;
    expect(await g.decodeJwt(deep, SECRET)).toBeNull();
  });
  it("decodeJwtJwks caps the token length like decodeJwt", async () => {
    const huge = `${b64u(`{"alg":"RS256","x":"${"a".repeat(20000)}"}`)}.e30.AAAA`;
    expect(await g.decodeJwtJwks(huge, { keys: [] })).toBeNull();
  });
});

describe("S2: crit", () => {
  it("any crit header is rejected (RFC 7515 §4.1.11)", async () => {
    const claims = '{"sub":"1","exp":9999999999}';
    expect(await g.decodeJwt(await hs256(HEAD, claims), SECRET)).toEqual({ sub: "1", exp: 9999999999 });
    for (const crit of ['["x"]', "[]", '["b64"]', "null", '"exp"']) {
      const header = `{"alg":"HS256","typ":"JWT","crit":${crit},"b64":false}`;
      expect(await g.decodeJwt(await hs256(header, claims), SECRET), crit).toBeNull();
    }
  });
  it("encodeJwt refuses to emit crit", async () => {
    await expect(g.encodeJwt({}, SECRET, { headers: { crit: ["exp"] } })).rejects.toThrow(RangeError);
    await expect(g.encodeJwt({}, SECRET, { headers: { kid: "k1" } })).resolves.toMatch(/\./);
  });
});

describe("S3: non-finite numbers", () => {
  it("exp, nbf and iat must be finite", async () => {
    for (const claims of ['{"exp":1e400}', '{"exp":9999999999,"nbf":-1e400}', '{"exp":9999999999,"iat":1e400}', '{"exp":9999999999,"iat":"0"}', '{"exp":9999999999,"iat":true}']) {
      expect(await g.decodeJwt(await hs256(HEAD, claims), SECRET), claims).toBeNull();
    }
    expect(await g.decodeJwt(await hs256(HEAD, '{"exp":9999999999,"iat":1.5,"nbf":0}'), SECRET)).not.toBeNull();
  });
  it("verifySignedToken rejects exp=1e400", async () => {
    expect(await g.verifySignedToken(await signedToken('{"d":{"a":1},"exp":9999999999,"jti":"x","p":"default"}'), SECRET)).toEqual({ a: 1 });
    expect(await g.verifySignedToken(await signedToken('{"d":{"a":1},"exp":1e400,"jti":"x","p":"default"}'), SECRET)).toBeNull();
    // A purpose that isn't JSON-serialisable never makes verify throw.
    expect(await g.verifySignedToken(await signedToken('{"d":{},"p":[1e400]}'), SECRET)).toBeNull();
  });
  it("NaN and Infinity can't be encoded (RFC 8259)", async () => {
    for (const bad of [NaN, Infinity, -Infinity]) {
      await expect(g.encodeJwt({ x: bad }, SECRET)).rejects.toThrow(RangeError);
      await expect(g.encodeJwt({ exp: bad }, SECRET)).rejects.toThrow(RangeError);
      await expect(g.generateSignedToken(SECRET, { x: [bad] })).rejects.toThrow(RangeError);
    }
  });
});

describe("S5: canonical base64url in JWT segments", () => {
  it("strict decoder", () => {
    expect(b64urlDecodeStrict("")).toEqual(new Uint8Array());
    expect(b64urlDecodeStrict("AQ")).toEqual(Uint8Array.of(1));
    expect(b64urlDecodeStrict("AR")).toBeNull(); // non-zero spare bits
    expect(b64urlDecodeStrict("AQI")).toEqual(Uint8Array.of(1, 2));
    expect(b64urlDecodeStrict("AQJ")).toBeNull();
    expect(b64urlDecodeStrict("AQ==")).toBeNull();
    expect(b64urlDecodeStrict("A")).toBeNull();
    expect(b64urlDecodeStrict("a+b/")).toBeNull();
    expect(b64urlDecodeStrict("AQé")).toBeNull();
    // The lenient decoder (non-JWT uses) still accepts padding.
    expect(b64urlDecode("AQ==")).toEqual(Uint8Array.of(1));
  });
  it("malleated signatures, headers and payloads are rejected", async () => {
    const t = await g.encodeJwt({ sub: "1" }, SECRET);
    expect(await g.decodeJwt(t, SECRET)).not.toBeNull();
    const [h, p, sig] = t.split(".") as [string, string, string];
    // 32-byte HMAC = 43 chars: the last carries 2 spare bits.
    const last = sig.at(-1)!;
    const B = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const twin = B[B.indexOf(last) ^ 1]!;
    for (const s of [`${sig}=`, `${sig}==`, `${sig.slice(0, -1)}${twin}`, `${sig}!!!!`, sig.replace(/-/g, "+").replace(/_/g, "/")]) {
      if (s === sig) continue;
      expect(await g.decodeJwt(`${h}.${p}.${s}`, SECRET), s).toBeNull();
    }
    expect(await g.decodeJwt(`${h}=.${p}.${sig}`, SECRET)).toBeNull();
  });
});

describe("S6: public keys are not HMAC secrets", () => {
  const bad = [
    "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE\n-----END PUBLIC KEY-----",
    "  \n-----BEGIN RSA PUBLIC KEY-----xxxxxxxx",
    "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ user@host",
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI user@host",
    "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTY=",
    '{"kty":"RSA","n":"0vx7agoebGcQSuu","e":"AQAB"}',
    "　 -----BEGIN CERTIFICATE-----abc",
  ];
  it("throws in every HMAC entry point", async () => {
    for (const s of bad) {
      await expect(g.encodeJwt({}, s), s).rejects.toThrow(RangeError);
      await expect(g.decodeJwt("a.b.c", s), s).rejects.toThrow(RangeError);
      await expect(g.generateSignedToken(s), s).rejects.toThrow(RangeError);
      await expect(g.verifySignedToken("a.b", s), s).rejects.toThrow(RangeError);
    }
  });
  it("ordinary secrets that merely contain those words still work", async () => {
    for (const s of ["my-ssh-rsa-like-secret-123", "x-----BEGIN-----padding", '{"k":"v","kty":"oct"}xx']) {
      expect(await g.decodeJwt(await g.encodeJwt({ a: 1 }, s), s)).toMatchObject({ a: 1 });
    }
  });
});

describe("S7: aud and iat", () => {
  it("a token with aud is rejected when no audience is configured", async () => {
    const t = await g.encodeJwt({ sub: "1" }, SECRET, { audience: "api" });
    expect(await g.decodeJwt(t, SECRET)).toBeNull();
    expect(await g.decodeJwt(t, SECRET, { audience: "api" })).toMatchObject({ aud: "api" });
    expect(await g.decodeJwt(t, SECRET, { audience: "other" })).toBeNull();
    expect(await g.decodeJwt(t, SECRET, { verifyAud: false })).toMatchObject({ aud: "api" });
    await expect(g.decodeJwt(t, SECRET, { audience: "api", verifyAud: false })).rejects.toThrow(RangeError);
    await expect(g.decodeJwtJwks(t, { keys: [] }, { audience: "api", verifyAud: false })).rejects.toThrow(RangeError);
    const list = await g.encodeJwt({ aud: ["a", "b"] }, SECRET);
    expect(await g.decodeJwt(list, SECRET)).toBeNull();
    expect(await g.decodeJwt(list, SECRET, { audience: "b" })).toMatchObject({ aud: ["a", "b"] });
    const noAud = await g.encodeJwt({ sub: "1" }, SECRET);
    expect(await g.decodeJwt(noAud, SECRET)).not.toBeNull();
    expect(await g.decodeJwt(noAud, SECRET, { audience: "api" })).toBeNull();
  });
  it("a future iat is accepted (clock skew between issuers), a malformed one is not", async () => {
    const future = await hs256(HEAD, `{"exp":9999999999,"iat":${Math.floor(Date.now() / 1000) + 1e6}}`);
    expect(await g.decodeJwt(future, SECRET)).not.toBeNull();
    expect(await g.decodeJwt(await hs256(HEAD, '{"exp":9999999999,"iat":[1]}'), SECRET)).toBeNull();
  });
});

type RsaPair = CryptoKeyPair;
/** ``t`` with its header swapped for ``header`` (the signature no longer matters). */
async function hs256Header(header: Record<string, unknown>, t: string): Promise<string> {
  const [, body, sig] = t.split(".");
  return `${b64u(JSON.stringify(header))}.${body}.${sig}`;
}
async function rsa(bits: number, name = "RSASSA-PKCS1-v1_5"): Promise<RsaPair> {
  return (await subtle.generateKey({ name, modulusLength: bits, publicExponent: Uint8Array.of(1, 0, 1), hash: "SHA-256" }, true, ["sign", "verify"])) as RsaPair;
}
async function rs256(pair: RsaPair, claims: Record<string, unknown>, header: Record<string, unknown> = { alg: "RS256", typ: "JWT" }): Promise<string> {
  const input = `${b64u(JSON.stringify(header))}.${b64u(JSON.stringify(claims))}`;
  return `${input}.${b64u(new Uint8Array(await subtle.sign("RSASSA-PKCS1-v1_5", pair.privateKey, enc.encode(input))))}`;
}
function spkiPem(der: ArrayBuffer): string {
  let bin = "";
  for (const b of new Uint8Array(der)) bin += String.fromCharCode(b);
  return `-----BEGIN PUBLIC KEY-----\n${btoa(bin).replace(/.{1,64}/g, "$&\n")}-----END PUBLIC KEY-----\n`;
}

describe("S8: RSA >= 2048 bits on verify; JWK use/alg/key_ops", () => {
  it("1024-bit RSA keys don't verify", async () => {
    const small = await rsa(1024);
    const t = await rs256(small, { sub: "1", exp: 9999999999 });
    const pemKey = spkiPem(await subtle.exportKey("spki", small.publicKey));
    const jwk = await subtle.exportKey("jwk", small.publicKey);
    for (const key of [pemKey, jwk, small.publicKey]) {
      await expect(g.decodeJwt(t, key, { algorithms: ["RS256"] })).rejects.toThrow(/2048/);
      // A too-small key is a configuration error even with several algorithms (as in Python).
      await expect(g.decodeJwt(t, key, { algorithms: ["RS256", "RS512"] })).rejects.toThrow(/2048/);
      await expect(g.decodeJwt(t, key, { algorithms: ["RS256", "ES256"] })).rejects.toThrow(/2048/);
    }
    // ...but a header that picks an algorithm the key can't do is just an invalid token.
    const es = await hs256Header({ alg: "ES256", typ: "JWT" }, t);
    expect(await g.decodeJwt(es, pemKey, { algorithms: ["RS256", "ES256"] })).toBeNull();
    await expect(g.decodeJwt(t, "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n", { algorithms: ["RS256", "ES256"] })).rejects.toThrow();
    expect(await g.decodeJwtJwks(t, { keys: [jwk] }, { algorithms: ["RS256"] })).toBeNull();
  });
  it("JWKS honours use, alg and key_ops", async () => {
    const pair = await rsa(2048);
    const t = await rs256(pair, { sub: "1", exp: 9999999999 }, { alg: "RS256", typ: "JWT", kid: "k" });
    const { alg: _alg, key_ops: _ops, ...jwk } = await subtle.exportKey("jwk", pair.publicKey);
    const ok = { ...jwk, kid: "k" };
    const direct = await g.decodeJwt(t, ok, { algorithms: ["RS256"] }).catch((e) => String(e));
    expect(direct).toMatchObject({ sub: "1" });
    // Default algorithms (RS256) apply to the keys too.
    expect(await g.decodeJwtJwks(t, { keys: [ok] })).toMatchObject({ sub: "1" });
    expect(await g.decodeJwtJwks(t, { keys: [{ ...ok, use: "sig", alg: "RS256", key_ops: ["verify"] }] })).toMatchObject({ sub: "1" });
    for (const extra of [{ use: "enc" }, { alg: "PS256" }, { alg: "RS512" }, { key_ops: ["encrypt"] }, { key_ops: "verify" }, { key_ops: [] }]) {
      expect(await g.decodeJwtJwks(t, { keys: [{ ...ok, ...extra } as JsonWebKey] }), JSON.stringify(extra)).toBeNull();
    }
    // A skipped key doesn't hide a good one after it.
    expect(await g.decodeJwtJwks(t, { keys: [{ ...ok, use: "enc" }, ok] as JsonWebKey[] })).toMatchObject({ sub: "1" });
  });
});

describe("S9: option validation", () => {
  it("leeway must be finite and >= 0", async () => {
    const expired = await hs256(HEAD, `{"exp":${Math.floor(Date.now() / 1000) - 10}}`);
    for (const leeway of [NaN, Infinity, -1, "5" as never]) {
      await expect(g.decodeJwt(expired, SECRET, { leeway }), String(leeway)).rejects.toThrow(RangeError);
      await expect(g.decodeJwtJwks(expired, { keys: [] }, { leeway })).rejects.toThrow(RangeError);
    }
    expect(await g.decodeJwt(expired, SECRET, { leeway: 30 })).not.toBeNull();
  });
  it("TOTP/Steam window is 0..10 and HOTP lookAhead 0..100", async () => {
    const secret = g.generateTotpSecret();
    for (const window of [11, -1, 1.5, NaN, 100000]) {
      await expect(g.verifyTotp(secret, "123456", { window })).rejects.toThrow(RangeError);
      await expect(g.findTotpStep(secret, "garbage", { window })).rejects.toThrow(RangeError);
      await expect(g.verifySteamCode(secret, "ABCDE", { window })).rejects.toThrow(RangeError);
    }
    for (const lookAhead of [101, -1, 2.5]) await expect(g.verifyHotp(secret, "123456", 0, { lookAhead })).rejects.toThrow(RangeError);
    expect(g.MAX_TOTP_WINDOW).toBe(10);
    expect(g.MAX_HOTP_LOOK_AHEAD).toBe(100);
    const code = await g.totpNow(secret);
    expect(await g.verifyTotp(secret, code, { window: 10 })).toBe(true);
    expect(await g.verifyTotp(secret, code, { window: 0 })).toBe(true);
    expect(await g.verifyHotp(secret, await g.hotp(secret, 100), 0, { lookAhead: 100 })).toBe(101);
  });
  it("Steam codes support replay protection", async () => {
    const secret = g.generateTotpSecret();
    const at = 1_700_000_000;
    const code = await g.steamCode(secret, at);
    const step = Math.floor(at / 30);
    expect(await g.findSteamStep(secret, code, { at })).toBe(step);
    expect(await g.findSteamStep(secret, code.toLowerCase(), { at: at + 30 })).toBe(step);
    expect(await g.verifySteamCode(secret, code, { at, lastUsedStep: step })).toBe(false);
    expect(await g.verifySteamCode(secret, code, { at, lastUsedStep: step - 1 })).toBe(true);
    expect(await g.findSteamStep(secret, code, { at: at + 90 })).toBeNull();
    expect(await g.findSteamStep(secret, "ABCD", { at })).toBeNull();
  });
});

describe("S10: PBKDF2 iteration count", () => {
  it("only plain decimal counts verify", async () => {
    const h = await g.hashCode("123456", null, 1000);
    const [p, , salt, dk] = h.split("$");
    expect(await g.verifyCode("123456", h)).toBe(true);
    for (const it of [" 1000", "1000 ", "+1000", "1_000", "1e3", "0x3e8", "01000", "1000.0", "999", "100000000", ""]) {
      expect(await g.verifyCode("123456", `${p}$${it}$${salt}$${dk}`), JSON.stringify(it)).toBe(false);
    }
  });
  it("codeNeedsRehash", async () => {
    const h = await g.hashCode("123456", null, 1000);
    expect(g.codeNeedsRehash(h, 1000)).toBe(false);
    expect(g.codeNeedsRehash(h)).toBe(true);
    expect(g.codeNeedsRehash(h, 500)).toBe(true);
    expect(g.codeNeedsRehash(`pbkdf2-sha256$${g.KDF_ITERATIONS}$a$b`)).toBe(false);
    for (const bad of ["", "sha256$abc", "pbkdf2-sha256$1e5$a$b", "pbkdf2-sha256$100000$a", null, 42]) expect(g.codeNeedsRehash(bad)).toBe(true);
  });
});

describe("S11: explicit typing", () => {
  it("typ is checked only when asked, case-insensitively, without application/", async () => {
    const claims = '{"exp":9999999999}';
    const jwt = await hs256(HEAD, claims);
    const at = await hs256('{"alg":"HS256","typ":"at+jwt"}', claims);
    const app = await hs256('{"alg":"HS256","typ":"application/AT+JWT"}', claims);
    const none = await hs256('{"alg":"HS256"}', claims);
    expect(await g.decodeJwt(at, SECRET)).not.toBeNull();
    expect(await g.decodeJwt(jwt, SECRET, { typ: "JWT" })).not.toBeNull();
    expect(await g.decodeJwt(jwt, SECRET, { typ: "at+jwt" })).toBeNull();
    expect(await g.decodeJwt(at, SECRET, { typ: "at+jwt" })).not.toBeNull();
    expect(await g.decodeJwt(app, SECRET, { typ: "at+jwt" })).not.toBeNull();
    expect(await g.decodeJwt(at, SECRET, { typ: "application/at+jwt" })).not.toBeNull();
    expect(await g.decodeJwt(none, SECRET, { typ: "JWT" })).toBeNull();
    await expect(g.decodeJwt(jwt, SECRET, { typ: 5 as never })).rejects.toThrow(TypeError);
  });
});

describe("S11b: encode keeps a string typ; JWT segments are UTF-8 only", () => {
  it("issues explicitly typed tokens", async () => {
    const t = await g.encodeJwt({ sub: "u", aud: "a" }, SECRET, { headers: { typ: "at+jwt", kid: "k" } });
    expect(JSON.parse(atob((t.split(".")[0] ?? "").replace(/-/g, "+").replace(/_/g, "/")))).toEqual({ typ: "at+jwt", kid: "k", alg: "HS256" });
    expect(await g.decodeJwt(t, SECRET, { typ: "at+jwt", audience: "a" })).not.toBeNull();
    expect(await g.decodeJwt(t, SECRET, { typ: "JWT", audience: "a" })).toBeNull();
    const t2 = await g.encodeJwt({ sub: "u" }, SECRET, { headers: { typ: 1 } });
    expect(await g.decodeJwt(t2, SECRET, { typ: "JWT" })).not.toBeNull();
  });
  it("rejects UTF-16 segments, ignores a UTF-8 BOM", async () => {
    const exp = Math.floor(Date.now() / 1000) + 600;
    const utf16 = (s: string) => { const b = new Uint8Array(2 + s.length * 2); b[0] = 0xff; b[1] = 0xfe; for (let i = 0; i < s.length; i++) b[2 + 2 * i] = s.charCodeAt(i); return b; };
    const sign = async (h: Uint8Array, p: Uint8Array) => {
      const input = `${b64u(h)}.${b64u(p)}`;
      const key = await subtle.importKey("raw", enc.encode(SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
      return `${input}.${b64u(new Uint8Array(await subtle.sign("HMAC", key, enc.encode(input))))}`;
    };
    const body = `{"exp":${exp}}`;
    expect(await g.decodeJwt(await sign(enc.encode(HEAD), utf16(body)), SECRET)).toBeNull();
    expect(await g.decodeJwt(await sign(utf16(HEAD), enc.encode(body)), SECRET)).toBeNull();
    const bom = new Uint8Array([0xef, 0xbb, 0xbf, ...enc.encode(body)]);
    expect(await g.decodeJwt(await sign(enc.encode(HEAD), bom), SECRET)).toEqual({ exp });
  });
});
