/**
 * Signed, self-expiring tokens (magic links, email verification, password
 * resets) and standard JWTs (spec §9-§10). Same wire formats as Python.
 */

import { b64url, b64urlDecode, b64urlDecodeStrict, bytesEqual, concat, cpLength, fromUtf8, isAscii, safeEquals, utf8 } from "./internal/bytes.js";
import { type AsymAlg, type AsymKey, ES_SIZES, KeyMismatchError, signParams, signingKey, verifyingKey } from "./internal/pem.js";
import { pyDumps, pyStr } from "./internal/pyjson.js";
import { buf, digest, type Hash, hmac, randomBytes, subtle } from "./internal/webcrypto.js";
import { subkeyKey } from "./keys.js";

/** Minimum length (in characters) of HMAC secrets for tokens and HS* JWTs. */
export const MIN_SECRET_LENGTH = 16;
const MAX_TOKEN_LENGTH = 8192;
/** JWTs may be larger: an ML-DSA-87 signature alone is ~6.2 KB of base64url. */
const MAX_JWT_LENGTH = 16384;

/** Python's ``str.isspace`` set, so ``lstrip()`` and this regex strip the same characters. */
const LEADING_SPACE = /^[\t\n\v\f\r \x1c-\x1f\x85\xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+/;
/** Public-key formats that must never be used as an HMAC secret (CVE-2022-29217 class). */
const PUBLIC_KEY_PREFIXES = ["-----BEGIN", "ssh-rsa", "ssh-ed25519", "ecdsa-sha2-", '{"kty"'];

function checkSecret(secret: unknown): asserts secret is string {
  if (typeof secret !== "string" || cpLength(secret) < MIN_SECRET_LENGTH) {
    throw new RangeError(`secret must be a string of at least ${MIN_SECRET_LENGTH} characters; a short secret can be brute-forced from any token.`);
  }
  const head = secret.replace(LEADING_SPACE, "");
  if (PUBLIC_KEY_PREFIXES.some((p) => head.startsWith(p))) {
    // A public key is public: an HMAC "secret" anyone can read lets anyone forge tokens.
    throw new RangeError("secret looks like a PEM/SSH/JWK key; HMAC needs a private random secret. For RS/PS/ES/EdDSA/ML-DSA pass the key with a matching algorithm.");
  }
}

const now = (): number => Date.now() / 1000;

/** JSON from a base64url segment, or undefined. ``strict``: canonical base64url only (JWT). */
function parseJson(seg: string, strict = false): unknown {
  const raw = strict ? b64urlDecodeStrict(seg) : b64urlDecode(seg);
  if (raw === null) return undefined;
  try {
    return JSON.parse(fromUtf8(raw));
  } catch {
    return undefined;
  }
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
/** A finite JSON number: NaN never arrives from JSON.parse, but ``1e400`` parses to Infinity. */
const isNum = (v: unknown): v is number => typeof v === "number" && Number.isFinite(v);
const has = (o: object, k: string): boolean => Object.prototype.hasOwnProperty.call(o, k);

// ---------------------------------------------------------------------------
// Signed tokens
// ---------------------------------------------------------------------------

async function sign(secret: string, body: string, context: string | null | undefined): Promise<string> {
  let msg = utf8(body);
  if (context != null) msg = concat(msg, Uint8Array.of(0x1f), await digest("SHA-256", utf8(context)));
  return b64url(await hmac(await subkeyKey(secret, "token"), msg));
}

export interface SignedTokenOptions {
  /** Binds the token to one flow (``"login"``, ``"reset"``…). Default ``"default"``. */
  purpose?: string;
  /** Lifetime in **minutes** (default 15). ``null`` = never expires. */
  expiry?: number | null;
  /**
   * Value the token is bound to (session id, device cookie). Signed but not
   * stored in the token: a leaked link only works where the same context is presented.
   */
  context?: string | null;
}

/**
 * URL-safe signed token: ``<base64url(json)>.<base64url(HMAC-SHA256)>``.
 * The payload is readable (not encrypted). Verifies in Python and JS.
 */
export async function generateSignedToken(secret: string, data: Record<string, unknown> | null = null, options: SignedTokenOptions = {}): Promise<string> {
  checkSecret(secret);
  const purpose = options.purpose ?? "default";
  if (typeof purpose !== "string") throw new TypeError("purpose must be a string.");
  const expiry = options.expiry === undefined ? 15 : options.expiry;
  if (expiry !== null && (typeof expiry !== "number" || !Number.isFinite(expiry) || expiry <= 0)) throw new RangeError("expiry must be a positive, finite number of minutes.");
  if (options.context != null && typeof options.context !== "string") throw new TypeError("context must be a string.");
  const payload: Record<string, unknown> = { p: purpose, jti: b64url(randomBytes(12)), d: data && Object.keys(data).length ? data : {} };
  if (expiry !== null) payload.exp = Math.floor(now() + expiry * 60);
  const body = b64url(utf8(pyDumps(payload, true)));
  return `${body}.${await sign(secret, body, options.context)}`;
}

export interface TokenMeta<T = Record<string, unknown>> {
  data: T;
  jti: unknown;
  exp: number | null;
}

/**
 * The token's ``data`` if signature, purpose and expiry check out, else null.
 * With ``withMeta: true`` returns ``{ data, jti, exp }``. Never throws on bad tokens.
 */
export async function verifySignedToken<T = Record<string, unknown>>(token: unknown, secret: string, options: { purpose?: string; context?: string | null; withMeta: true }): Promise<TokenMeta<T> | null>;
export async function verifySignedToken<T = Record<string, unknown>>(token: unknown, secret: string, options?: { purpose?: string; context?: string | null; withMeta?: false }): Promise<T | null>;
export async function verifySignedToken(token: unknown, secret: string, options: { purpose?: string; context?: string | null; withMeta?: boolean } = {}): Promise<unknown> {
  checkSecret(secret);
  if (typeof token !== "string" || token.length > MAX_TOKEN_LENGTH || !isAscii(token)) return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [body, sig] = parts as [string, string];
  const context = options.context;
  if (context != null && typeof context !== "string") return null;
  if (!safeEquals(await sign(secret, body, context), sig)) return null;
  const payload = parseJson(body);
  if (!isObject(payload)) return null;
  let purpose: string;
  try {
    purpose = pyStr(payload.p ?? "");
  } catch {
    return null;
  }
  if (!safeEquals(purpose, options.purpose ?? "default")) return null;
  const exp = payload.exp;
  if (exp !== undefined && exp !== null && (!isNum(exp) || now() >= exp)) return null;
  const data = "d" in payload ? payload.d : {};
  if (options.withMeta) return { data, jti: payload.jti ?? null, exp: exp ?? null };
  return data;
}

// ---------------------------------------------------------------------------
// JWT
// ---------------------------------------------------------------------------

export type HsAlg = "HS256" | "HS384" | "HS512";
export type JwtAlgorithm = HsAlg | AsymAlg;
export type { AsymAlg, AsymKey };

const HS: Record<HsAlg, Hash> = { HS256: "SHA-256", HS384: "SHA-384", HS512: "SHA-512" };
const ASYM: readonly AsymAlg[] = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];
const KNOWN = [...Object.keys(HS), ...ASYM].sort();
const isAsym = (a: string): a is AsymAlg => (ASYM as readonly string[]).includes(a);
const isHs = (a: string): a is HsAlg => a in HS;

export interface EncodeJwtOptions {
  /** Default ``"HS256"``. RS/PS/ES/EdDSA/ML-DSA take a private key. */
  algorithm?: JwtAlgorithm;
  /** Minutes until ``exp`` (default 15); ``null`` = no ``exp``. */
  expiry?: number | null;
  issuer?: string | null;
  audience?: string | null;
  /**
   * Extra header fields (``alg``/``typ`` are always set by the library).
   * ``crit`` is refused: no extensions are implemented, so verifiers reject it.
   */
  headers?: Record<string, unknown>;
}

/**
 * Standard JWT (RFC 7519), readable by any JWT library. ``iat``/``exp``/``iss``/``aud``
 * are added unless already in ``claims``. HS* take a shared secret (16+ chars);
 * RS/PS/ES/EdDSA and the post-quantum ML-DSA-44/65/87 (FIPS 204, RFC 9964) take a
 * PEM / JWK / CryptoKey private key. ``alg: none`` is impossible.
 */
export async function encodeJwt(claims: Record<string, unknown>, secret: string | AsymKey, options: EncodeJwtOptions = {}): Promise<string> {
  const algorithm = options.algorithm ?? "HS256";
  const asym = isAsym(algorithm);
  if (!asym) checkSecret(secret);
  if (!isHs(algorithm) && !asym) throw new RangeError(`algorithm must be one of ${JSON.stringify(KNOWN)}.`);
  const expiry = options.expiry === undefined ? 15 : options.expiry;
  if (expiry !== null && (typeof expiry !== "number" || !Number.isFinite(expiry) || expiry <= 0)) throw new RangeError("expiry must be a positive, finite number of minutes.");
  const t = Math.floor(now());
  const payload: Record<string, unknown> = { ...claims };
  if (!("iat" in payload)) payload.iat = t;
  if (expiry !== null && !("exp" in payload)) payload.exp = Math.floor(t + expiry * 60);
  if (options.issuer != null && !("iss" in payload)) payload.iss = options.issuer;
  if (options.audience != null && !("aud" in payload)) payload.aud = options.audience;
  if (options.headers != null && has(options.headers, "crit")) throw new RangeError("headers must not contain 'crit': no JWS extensions are supported, and decodeJwt rejects it.");
  const header: Record<string, unknown> = { ...(options.headers ?? {}) };
  delete header.alg;
  delete header.typ;
  // A string typ from headers wins (RFC 8725 §3.11 explicit typing, e.g. "at+jwt"); otherwise "JWT".
  const typ = options.headers != null && typeof options.headers.typ === "string" ? options.headers.typ : "JWT";
  const fullHeader = { ...header, alg: algorithm, typ };
  // Python dict update keeps the original key position for alg/typ overrides.
  const ordered = options.headers ? reorder(options.headers, fullHeader) : fullHeader;
  const input = `${b64url(utf8(pyDumps(ordered)))}.${b64url(utf8(pyDumps(payload)))}`;
  let sig: Uint8Array;
  if (asym) {
    const key = await signingKey(algorithm, secret as AsymKey);
    sig = new Uint8Array(await subtle().sign(signParams(algorithm), key, buf(utf8(input))));
  } else {
    sig = await hmac(utf8(secret as string), utf8(input), HS[algorithm as HsAlg], true);
  }
  return `${input}.${b64url(sig)}`;
}

/** ``{**headers, "alg": a, "typ": "JWT"}`` in Python keeps the first-seen position of every key. */
function reorder(original: Record<string, unknown>, merged: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const k of Object.keys(original)) out[k] = merged[k];
  for (const k of Object.keys(merged)) if (!(k in out)) out[k] = merged[k];
  return out;
}

export interface DecodeJwtOptions {
  /** Accepted algorithms, pinned by you (never taken from the token). Default ``["HS256"]``. */
  algorithms?: readonly JwtAlgorithm[];
  issuer?: string | null;
  /**
   * Required ``aud`` (exact match, or contained in an ``aud`` array). When not
   * set, a token that *has* an ``aud`` is rejected (RFC 7519 §4.1.3) unless
   * ``verifyAud`` is false.
   */
  audience?: string | null;
  /**
   * Default true. ``false`` skips the ``aud`` check entirely: tokens with any
   * (or no) ``aud`` pass. Only for verifiers that check the audience themselves;
   * can't be combined with ``audience`` (throws).
   */
  verifyAud?: boolean;
  /** Seconds of clock skew allowed for ``exp``/``nbf``: a finite number >= 0. */
  leeway?: number;
  /** Reject tokens without ``exp`` (default true). */
  requireExp?: boolean;
  /**
   * Required header ``typ`` (RFC 8725 §3.11 explicit typing), e.g. ``"at+jwt"``
   * for RFC 9068 access tokens. Compared case-insensitively with an optional
   * ``application/`` prefix ignored. Default: not checked.
   */
  typ?: string | null;
}

/** ``typ`` / ``cty`` comparison form (RFC 7515 §4.1.9): lower-case, without ``application/``. */
const mediaType = (t: string): string => {
  const l = t.toLowerCase();
  return l.startsWith("application/") ? l.slice(12) : l;
};

/** Programmer errors in the options throw, whatever the token. */
function checkDecodeOptions(options: DecodeJwtOptions): void {
  const leeway = options.leeway ?? 0;
  if (typeof leeway !== "number" || !Number.isFinite(leeway) || leeway < 0) throw new RangeError("leeway must be a finite, non-negative number of seconds.");
  if (options.audience != null && options.verifyAud === false) throw new RangeError("Pass either audience or verifyAud: false, not both.");
  if (options.typ != null && (typeof options.typ !== "string" || !options.typ)) throw new TypeError("typ must be a non-empty string.");
}

/**
 * The claims if the JWT is valid, else null (never throws on bad tokens).
 * Throws only for programmer errors: bad ``algorithms`` or options, a short
 * secret or one that is a public key, or (with one pinned algorithm) a key of
 * the wrong type/curve/size. HS and asymmetric algorithms can't be mixed
 * (algorithm-confusion protection). Tokens with a ``crit`` header, a
 * non-canonical base64url segment, a non-finite ``exp``/``nbf``/``iat`` or an
 * ``aud`` you didn't ask for (see ``verifyAud``) are rejected.
 */
export async function decodeJwt<T extends Record<string, unknown> = Record<string, unknown>>(token: unknown, secret: string | AsymKey, options: DecodeJwtOptions = {}): Promise<T | null> {
  const algorithms = options.algorithms ?? ["HS256"];
  if (typeof algorithms === "string" || !Array.isArray(algorithms) || !algorithms.length || !algorithms.every((a) => KNOWN.includes(a))) {
    throw new RangeError(`algorithms must be an array drawn from ${JSON.stringify(KNOWN)}.`);
  }
  const asym = isAsym(algorithms[0]!);
  if (algorithms.some((a) => isAsym(a) !== asym)) throw new RangeError("Don't mix HS* and RS*/ES* algorithms in one decodeJwt call.");
  if (!asym) checkSecret(secret);
  checkDecodeOptions(options);
  if (typeof token !== "string" || token.length > MAX_JWT_LENGTH || !isAscii(token)) return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [head, body, sig] = parts as [string, string, string];
  // Only the header is parsed before the signature check; the claims are parsed
  // after it (the signature covers the literal segments, so the result is the same).
  const header = parseJson(head, true);
  const given = b64urlDecodeStrict(sig);
  if (!isObject(header) || given === null) return null;
  // RFC 7515 §4.1.11: no extensions are understood, so any ``crit`` is rejected.
  if (has(header, "crit")) return null;
  const alg = header.alg;
  if (typeof alg !== "string" || !algorithms.includes(alg as JwtAlgorithm)) return null;
  if (options.typ != null && (typeof header.typ !== "string" || mediaType(header.typ) !== mediaType(options.typ))) return null;
  const input = utf8(`${head}.${body}`);
  if (asym) {
    let key: CryptoKey;
    try {
      key = await verifyingKey(alg as AsymAlg, secret as AsymKey);
    } catch (e) {
      // With one pinned algorithm a wrong key is the caller's mistake: throw (like Python).
      // With several, the token's header picked the algorithm, so a mismatch is just an
      // invalid token: return null instead of letting attacker input raise. An unparsable
      // or too-small (RSA < 2048) key is a configuration error either way, as in Python.
      if (algorithms.length > 1 && e instanceof KeyMismatchError) return null;
      throw e;
    }
    if (alg.startsWith("ES") && given.length !== 2 * ES_SIZES[alg]!) return null;
    let ok = false;
    try {
      ok = await subtle().verify(signParams(alg as AsymAlg), key, buf(given), buf(input));
    } catch {
      ok = false;
    }
    if (!ok) return null;
  } else if (!bytesEqual(await hmac(utf8(secret as string), input, HS[alg as HsAlg], true), given)) {
    return null;
  }
  const claims = parseJson(body, true);
  if (!isObject(claims)) return null;
  const t = now();
  const leeway = options.leeway ?? 0;
  const { exp, nbf, iat } = claims;
  if (exp === undefined || exp === null) {
    if (options.requireExp ?? true) return null;
  } else if (!isNum(exp) || t - leeway >= exp) return null;
  if (nbf !== undefined && nbf !== null && (!isNum(nbf) || t + leeway < nbf)) return null;
  // ``iat`` is informational, but if present it must be a finite number.
  if (iat !== undefined && iat !== null && !isNum(iat)) return null;
  if (options.issuer != null && claims.iss !== options.issuer) return null;
  if (options.verifyAud !== false) {
    const aud = claims.aud;
    if (options.audience != null) {
      if (aud !== options.audience && !(Array.isArray(aud) && aud.includes(options.audience))) return null;
    } else if (aud !== undefined && aud !== null) {
      // RFC 7519 §4.1.3: a token meant for an audience must not be accepted by a verifier that names none.
      return null;
    }
  }
  return claims as T;
}

export interface Jwks {
  keys: JsonWebKey[];
}

type Jwk = JsonWebKey & { kid?: string; use?: string };

/** Key type/curve fits ``alg``, and ``use``/``alg``/``key_ops`` (RFC 7517 §4.2-4.4) allow verifying it. */
function jwkMatches(alg: string, jwk: Jwk): boolean {
  if (jwk.use !== undefined && jwk.use !== "sig") return false;
  // "Ed25519" is RFC 9864's fully-specified name for EdDSA over Ed25519 (Web Crypto exports it).
  if (jwk.alg !== undefined && jwk.alg !== alg && !(alg === "EdDSA" && jwk.alg === "Ed25519")) return false;
  if (jwk.key_ops != null && !(Array.isArray(jwk.key_ops) && jwk.key_ops.includes("verify"))) return false;
  if (alg === "EdDSA") return jwk.kty === "OKP" && jwk.crv === "Ed25519";
  if (alg.startsWith("ML-DSA")) return jwk.kty === "AKP" && jwk.alg === alg;
  if (alg.startsWith("RS") || alg.startsWith("PS")) return jwk.kty === "RSA";
  return jwk.kty === "EC" && jwk.crv === { ES256: "P-256", ES384: "P-384", ES512: "P-521" }[alg];
}

/**
 * Verify an asymmetric JWT against a JWKS (``{ keys: [...] }``). The token's
 * ``kid`` only *selects* among keys you trust; the algorithm stays pinned.
 * Keys whose type doesn't fit the token's algorithm, or whose ``use``,
 * ``alg`` or ``key_ops`` rule out verifying it, are skipped, and so are RSA
 * keys under 2048 bits.
 */
export async function decodeJwtJwks<T extends Record<string, unknown> = Record<string, unknown>>(token: unknown, jwks: Jwks, options: DecodeJwtOptions = {}): Promise<T | null> {
  const algorithms = options.algorithms ?? ["RS256"];
  if (!Array.isArray(algorithms) || !algorithms.length || !algorithms.every((a) => isAsym(a))) {
    throw new RangeError("decodeJwtJwks only supports RS/PS/ES/EdDSA/ML-DSA algorithms.");
  }
  checkDecodeOptions(options);
  if (typeof token !== "string" || token.length > MAX_JWT_LENGTH || !isAscii(token)) return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const header = parseJson(parts[0]!, true);
  if (!isObject(header)) return null;
  const kid = header.kid;
  const alg = header.alg;
  if (typeof alg !== "string" || !isAsym(alg)) return null;
  const keys = isObject(jwks) && Array.isArray(jwks.keys) ? jwks.keys : [];
  for (const jwk of keys as Jwk[]) {
    if (!isObject(jwk) || (kid !== undefined && kid !== null && jwk.kid !== kid)) continue;
    if (!jwkMatches(alg, jwk)) continue;
    let claims: T | null = null;
    try {
      // Pass the pinned algorithms explicitly: decodeJwt's own default is HS256.
      claims = await decodeJwt<T>(token, jwk, { ...options, algorithms });
    } catch {
      continue;
    }
    if (claims !== null) return claims;
  }
  return null;
}
