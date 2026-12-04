/**
 * Asymmetric JWT signing with keys generated fresh for each run (no key files
 * exist anywhere in the repo). Covers PKCS#8, SPKI, PKCS#1 and SEC1 PEMs, JWKs,
 * CryptoKeys, wrong-type keys and algorithm confusion.
 */

import { describe, expect, it } from "vitest";
import * as g from "../src/index.js";

const subtle = globalThis.crypto.subtle;

function pem(label: string, der: ArrayBuffer | Uint8Array): string {
  const bytes = der instanceof Uint8Array ? der : new Uint8Array(der);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  const b64 = btoa(bin).replace(/.{1,64}/g, "$&\n");
  return `-----BEGIN ${label}-----\n${b64}-----END ${label}-----\n`;
}

/** Content of the last OCTET STRING / BIT STRING inside a PKCS#8 / SPKI SEQUENCE (the inner PKCS#1 / SEC1 key). */
function inner(der: Uint8Array, tag: number): Uint8Array {
  const read = (i: number): [number, number, number] => {
    let len = der[i + 1]!;
    let p = i + 2;
    if (len & 0x80) {
      const n = len & 0x7f;
      len = 0;
      for (let k = 0; k < n; k++) len = len * 256 + der[p++]!;
    }
    return [der[i]!, p, p + len];
  };
  const [, start, end] = read(0);
  let i = start;
  let last: Uint8Array | null = null;
  while (i < end) {
    const [t, s, e] = read(i);
    if (t === tag) last = der.slice(tag === 0x03 ? s + 1 : s, e);
    i = e;
  }
  return last!;
}

type Kind = "rsa" | "p256" | "p384" | "p521" | "ed25519";
const PARAMS: Record<Kind, RsaHashedKeyGenParams | EcKeyGenParams | Algorithm> = {
  rsa: { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
  p256: { name: "ECDSA", namedCurve: "P-256" },
  p384: { name: "ECDSA", namedCurve: "P-384" },
  p521: { name: "ECDSA", namedCurve: "P-521" },
  ed25519: { name: "Ed25519" },
};

async function keys(kind: Kind) {
  const pair = (await subtle.generateKey(PARAMS[kind], true, ["sign", "verify"])) as CryptoKeyPair;
  const pkcs8 = new Uint8Array(await subtle.exportKey("pkcs8", pair.privateKey));
  const spki = new Uint8Array(await subtle.exportKey("spki", pair.publicKey));
  const forms: Record<string, string> = { private_pkcs8: pem("PRIVATE KEY", pkcs8), public_spki: pem("PUBLIC KEY", spki) };
  if (kind === "rsa") {
    forms.private_pkcs1 = pem("RSA PRIVATE KEY", inner(pkcs8, 0x04));
    forms.public_pkcs1 = pem("RSA PUBLIC KEY", inner(spki, 0x03));
  } else if (kind !== "ed25519") {
    forms.private_sec1 = pem("EC PRIVATE KEY", inner(pkcs8, 0x04));
  }
  return { forms, jwkPub: await subtle.exportKey("jwk", pair.publicKey), jwkPriv: await subtle.exportKey("jwk", pair.privateKey) };
}

const ALGS: [g.AsymAlg, Kind][] = [
  ["RS256", "rsa"], ["RS384", "rsa"], ["RS512", "rsa"], ["PS256", "rsa"], ["PS384", "rsa"], ["PS512", "rsa"],
  ["ES256", "p256"], ["ES384", "p384"], ["ES512", "p521"], ["EdDSA", "ed25519"],
];

const b64u = (b: Uint8Array | string): string => {
  const bytes = typeof b === "string" ? new TextEncoder().encode(b) : b;
  let bin = "";
  for (const x of bytes) bin += String.fromCharCode(x);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};

/** HS256 token made with raw Web Crypto, bypassing the library's secret checks. */
async function forgeHs256(claims: Record<string, unknown>, secret: string, header: Record<string, unknown> = { alg: "HS256", typ: "JWT" }): Promise<string> {
  const input = `${b64u(JSON.stringify(header))}.${b64u(JSON.stringify(claims))}`;
  const key = await subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return `${input}.${b64u(new Uint8Array(await subtle.sign("HMAC", key, new TextEncoder().encode(input))))}`;
}

describe.each(ALGS)("%s", (alg, kind) => {
  it("signs with every private key form and verifies with every public form", async () => {
    const k = await keys(kind);
    const privs = Object.entries(k.forms).filter(([f]) => f.startsWith("private")).map(([, v]) => v);
    const pubs = [...Object.values(k.forms), k.jwkPub];
    for (const priv of [...privs, k.jwkPriv]) {
      const t = await g.encodeJwt({ sub: "42" }, priv, { algorithm: alg, headers: { kid: kind } });
      expect(JSON.parse(atob(t.split(".")[0]!))).toEqual({ kid: kind, alg, typ: "JWT" });
      for (const pub of pubs) expect(await g.decodeJwt(t, pub, { algorithms: [alg] }), alg).toMatchObject({ sub: "42" });
      const tampered = t.slice(0, -4) + (t.endsWith("AAAA") ? "BBBB" : "AAAA");
      expect(await g.decodeJwt(tampered, k.forms.public_spki!, { algorithms: [alg] })).toBeNull();
    }
    // The RSA test key is generated for RS256, so its exported JWK says alg=RS256: drop it here.
    const { alg: jwkAlg, ...noAlg } = k.jwkPub;
    const jwks = { keys: [{ ...noAlg, kid: kind }] };
    const t = await g.encodeJwt({ sub: "1" }, k.forms.private_pkcs8!, { algorithm: alg, headers: { kid: kind } });
    expect(await g.decodeJwtJwks(t, jwks, { algorithms: [alg] })).toMatchObject({ sub: "1" });
    // A JWK that names its algorithm only verifies tokens of that algorithm (RFC 7517 §4.4).
    const named = await g.decodeJwtJwks(t, { keys: [{ ...k.jwkPub, kid: kind } as JsonWebKey] }, { algorithms: [alg] });
    // Web Crypto exports Ed25519 JWKs with RFC 9864's alg "Ed25519", accepted for EdDSA tokens.
    if (jwkAlg === alg || jwkAlg === undefined || (alg === "EdDSA" && jwkAlg === "Ed25519")) expect(named).toMatchObject({ sub: "1" });
    else expect(named).toBeNull();
  });
});

describe("key validation", () => {
  it("rejects wrong key types, wrong curves and small RSA keys", async () => {
    const rsa = await keys("rsa");
    const p256 = await keys("p256");
    await expect(g.encodeJwt({}, p256.forms.private_pkcs8!, { algorithm: "RS256" })).rejects.toThrow(/RSA/);
    await expect(g.encodeJwt({}, p256.forms.private_pkcs8!, { algorithm: "ES384" })).rejects.toThrow(/secp384r1/);
    await expect(g.encodeJwt({}, rsa.forms.private_pkcs8!, { algorithm: "EdDSA" })).rejects.toThrow(/Ed25519/);
    await expect(g.encodeJwt({}, rsa.forms.public_spki!, { algorithm: "RS256" })).rejects.toThrow(/private/);
    const small = (await subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 1024, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign"])) as CryptoKeyPair;
    const smallPem = pem("PRIVATE KEY", await subtle.exportKey("pkcs8", small.privateKey));
    await expect(g.encodeJwt({}, smallPem, { algorithm: "RS256" })).rejects.toThrow(/2048/);
  });
  it("blocks algorithm confusion", async () => {
    const rsa = await keys("rsa");
    // An attacker "signs" an HS256 token with the public key as the HMAC secret.
    const forged = await forgeHs256({ sub: "admin", exp: 9e9 }, rsa.forms.public_spki!);
    expect(await g.decodeJwt(forged, rsa.forms.public_spki!, { algorithms: ["RS256"] })).toBeNull();
    await expect(g.decodeJwt(forged, rsa.forms.public_spki!, { algorithms: ["RS256", "HS256"] })).rejects.toThrow(/mix/);
    // A public key can't be used as an HMAC secret at all (CVE-2022-29217 class).
    await expect(g.decodeJwt(forged, rsa.forms.public_spki!, { algorithms: ["HS256"] })).rejects.toThrow(/PEM/);
    await expect(g.encodeJwt({ sub: "admin" }, rsa.forms.public_spki!, { algorithm: "HS256" })).rejects.toThrow(RangeError);
    const rs = await g.encodeJwt({ sub: "1" }, rsa.forms.private_pkcs8!, { algorithm: "RS256" });
    expect(await g.decodeJwt(rs, rsa.forms.public_spki!, { algorithms: ["PS256"] })).toBeNull();
  });
  it("a token's header can't make decodeJwt throw when several algorithms are allowed", async () => {
    const rsa = await keys("rsa");
    const ec = await keys("p256");
    const es = await g.encodeJwt({ sub: "1" }, ec.forms.private_pkcs8!, { algorithm: "ES256" });
    expect(await g.decodeJwt(es, rsa.forms.public_spki!, { algorithms: ["RS256", "ES256"] })).toBeNull();
    await expect(g.decodeJwt(es, rsa.forms.public_spki!, { algorithms: ["ES256"] })).rejects.toThrow(RangeError);
  });
  it("JWKS skips keys of the wrong type and unknown kids", async () => {
    const ed = await keys("ed25519");
    const rsa = await keys("rsa");
    // Web Crypto exports Ed25519 JWKs with alg "Ed25519" (RFC 9864), which doesn't match an EdDSA token's alg: drop it.
    const { alg: _edAlg, ...edPub } = ed.jwkPub;
    const jwks = { keys: [{ ...rsa.jwkPub, kid: "r" }, { ...edPub, kid: "e" }] };
    const noKid = await g.encodeJwt({ sub: "1" }, ed.forms.private_pkcs8!, { algorithm: "EdDSA" });
    expect(await g.decodeJwtJwks(noKid, jwks, { algorithms: ["EdDSA"] })).toMatchObject({ sub: "1" });
    const unknown = await g.encodeJwt({ sub: "1" }, ed.forms.private_pkcs8!, { algorithm: "EdDSA", headers: { kid: "zzz" } });
    expect(await g.decodeJwtJwks(unknown, jwks, { algorithms: ["EdDSA"] })).toBeNull();
  });
});

// ML-DSA (FIPS 204, post-quantum; JOSE per RFC 9964). Skipped where Web Crypto lacks it (Node < 24.7).
const ML_DSA = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const;
const hasMlDsa = await subtle.generateKey({ name: "ML-DSA-44" }, false, ["sign", "verify"]).then(
  () => true,
  () => false,
);

async function mldsaKeys(alg: (typeof ML_DSA)[number]) {
  const pair = (await subtle.generateKey({ name: alg }, true, ["sign", "verify"])) as CryptoKeyPair;
  return {
    pair,
    privPem: pem("PRIVATE KEY", await subtle.exportKey("pkcs8", pair.privateKey)),
    pubPem: pem("PUBLIC KEY", await subtle.exportKey("spki", pair.publicKey)),
    jwkPub: await subtle.exportKey("jwk", pair.publicKey),
    jwkPriv: await subtle.exportKey("jwk", pair.privateKey),
  };
}

describe.skipIf(!hasMlDsa).each(ML_DSA)("%s", (alg) => {
  it("signs with PEM, JWK and CryptoKey and verifies with every public form", async () => {
    const k = await mldsaKeys(alg);
    expect(k.jwkPub).toMatchObject({ kty: "AKP", alg });
    for (const priv of [k.privPem, k.jwkPriv, k.pair.privateKey]) {
      const t = await g.encodeJwt({ sub: "42" }, priv, { algorithm: alg, headers: { kid: "pq" } });
      expect(JSON.parse(atob(t.split(".")[0]!))).toEqual({ kid: "pq", alg, typ: "JWT" });
      for (const pub of [k.pubPem, k.privPem, k.jwkPub, k.jwkPriv, k.pair.publicKey]) {
        expect(await g.decodeJwt(t, pub, { algorithms: [alg] }), alg).toMatchObject({ sub: "42" });
      }
      const tampered = t.slice(0, -4) + (t.endsWith("AAAA") ? "BBBB" : "AAAA");
      expect(await g.decodeJwt(tampered, k.pubPem, { algorithms: [alg] })).toBeNull();
      expect(await g.decodeJwt(t.slice(0, -8), k.pubPem, { algorithms: [alg] })).toBeNull();
    }
    const other = await mldsaKeys(alg);
    const t = await g.encodeJwt({ sub: "1" }, k.privPem, { algorithm: alg, headers: { kid: "new" } });
    expect(await g.decodeJwt(t, other.pubPem, { algorithms: [alg] })).toBeNull();
    const jwks = { keys: [{ ...other.jwkPub, kid: "old" }, { ...k.jwkPub, kid: "new" }] };
    expect(await g.decodeJwtJwks(t, jwks, { algorithms: [alg] })).toMatchObject({ sub: "1" });
    const stale = await g.encodeJwt({ sub: "1" }, k.privPem, { algorithm: alg, headers: { kid: "old" } });
    expect(await g.decodeJwtJwks(stale, jwks, { algorithms: [alg] })).toBeNull();
  });
});

describe.skipIf(!hasMlDsa)("ML-DSA key validation", () => {
  it("rejects wrong key types and pins the parameter set", async () => {
    const k44 = await mldsaKeys("ML-DSA-44");
    const rsa = await keys("rsa");
    await expect(g.encodeJwt({}, k44.privPem, { algorithm: "ML-DSA-65" })).rejects.toThrow(/ML-DSA-65/);
    await expect(g.encodeJwt({}, rsa.forms.private_pkcs8!, { algorithm: "ML-DSA-44" })).rejects.toThrow(/ML-DSA-44/);
    await expect(g.encodeJwt({}, k44.pubPem, { algorithm: "ML-DSA-44" })).rejects.toThrow(/private/);
    await expect(g.encodeJwt({}, k44.jwkPub, { algorithm: "ML-DSA-44" })).rejects.toThrow(/private/);
    const t = await g.encodeJwt({}, k44.privPem, { algorithm: "ML-DSA-44" });
    await expect(g.decodeJwt(t, rsa.forms.public_spki!, { algorithms: ["ML-DSA-44"] })).rejects.toThrow(RangeError);
    expect(await g.decodeJwt(t, rsa.forms.public_spki!, { algorithms: ["ML-DSA-44", "RS256"] })).toBeNull();
    await expect(g.decodeJwt(t, k44.pubPem, { algorithms: ["ML-DSA-44", "HS256"] })).rejects.toThrow(/mix/);
  });
  it("ML-DSA-87 tokens with a few KB of claims fit under the JWT length cap", async () => {
    const k = await mldsaKeys("ML-DSA-87");
    const t = await g.encodeJwt({ blob: "x".repeat(3000) }, k.privPem, { algorithm: "ML-DSA-87" });
    expect(t.length).toBeGreaterThan(8192);
    expect(await g.decodeJwt(t, k.pubPem, { algorithms: ["ML-DSA-87"] })).toMatchObject({ blob: "x".repeat(3000) });
  });
});
