<p align="center">
<img src="https://raw.githubusercontent.com/nuhmanpk/generate-api-key/main/assets/hero.png" alt="generateapikey" width="600">
</p>

# generateapikey

**Secure API keys and MFA for JavaScript and TypeScript, with zero dependencies.**

It runs on Web Crypto only, so the same code works on Node.js 20+, Bun, Deno, Cloudflare Workers,
Vercel Edge and in browsers. It is **wire-compatible with the Python package**: a key, hash, code,
token or JWT made in one language verifies in the other.

[![npm](https://img.shields.io/npm/v/@nuhmanpk/generateapikey?label=npm)](https://www.npmjs.com/package/@nuhmanpk/generateapikey)
[![PyPI](https://img.shields.io/pypi/v/generateapikey?label=pypi)](https://pypi.org/project/generateapikey/)
![tests](https://img.shields.io/badge/tests-411%20passing-brightgreen)
![runtime checks](https://img.shields.io/badge/runtime%20checks-1%2C444%20passing-brightgreen)
![dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)
[![post-quantum](https://img.shields.io/badge/post--quantum-ML--DSA%20%28FIPS%20204%29-6f42c1)](https://github.com/nuhmanpk/generate-api-key#post-quantum-jwts-new-in-070)
![types](https://img.shields.io/badge/types-included-blue)
[![license](https://img.shields.io/badge/license-MIT-blue)](https://github.com/nuhmanpk/generate-api-key/blob/main/LICENSE)

```bash
npm i @nuhmanpk/generateapikey      # or: pnpm add / yarn add / bun add @nuhmanpk/generateapikey
deno add npm:@nuhmanpk/generateapikey
```

On npm the package is scoped (`@nuhmanpk/generateapikey`) because npm reserves names that look like
existing packages. On PyPI it is `generateapikey`. Both are the same library at the same version.

> **🛡️ New in 0.7.0: post-quantum JWTs.** `encodeJwt` now signs with **ML-DSA-44/65/87** (NIST FIPS 204, RFC 9964),
> the quantum-safe replacement for RSA, ECDSA and Ed25519 JWT signatures. RSA, ECDSA and Ed25519 signatures can all be broken by a large enough quantum computer, and in
> December 2026 eight large tech and AI companies [backed US guidance to move to NIST's
> post-quantum algorithms "as soon as possible"](https://www.cbc.ca/news/world/us-ai-tech-cryptography-joint-warning-9.7446062), and the NSA told National Security Systems to speed up the move. RSA-2048 has **not** been publicly broken;
> this release gives you the replacement before you need it.
> HS256/384/512, key hashing, TOTP and encryption at rest are symmetric and already safe.

```ts
const token = await encodeJwt({ sub: "42" }, mlDsaPrivateKey, { algorithm: "ML-DSA-65" });
const claims = await decodeJwt(token, mlDsaPublicKey, { algorithms: ["ML-DSA-65"] }); // Node 24.7+, Chromium, Workers
```

By the numbers (Apple M3, single thread, Node 24.11): `ML-DSA-65` signs 1,931 tokens/s and verifies 8,028/s,
against 2,347 and 33,343 for `RS256`. Tokens are 4,538 characters (462 for `RS256`). Live interop with
Python: 20/20 values verify in each direction.

## What's inside

| | |
|---|---|
| **API keys** | random or derived keys, prefixes, checksums, expiry, 11 charsets, entropy checks |
| **Storage** | SHA-256 / HMAC-SHA256 hashing with a pepper, constant-time verification |
| **Access control** | scopes with wildcards (`read:*`, `*`), key rotation with a grace period, a key store |
| **Framework auth** | `APIKeyAuth` plus adapters for **Hono, Express, Fastify, Koa, Next.js** and any fetch handler |
| **MFA** | TOTP / HOTP (RFC 6238 / 4226), recovery codes, email/SMS codes, Steam Guard, otpauth and Google Authenticator migration URIs, QR codes |
| **Tokens** | signed magic links bound to a purpose and session; JWT with HS, RS, PS, ES, EdDSA and post-quantum ML-DSA, plus JWKS |
| **Secrets at rest** | `SecretBox`: AES-256-GCM with key rotation |
| **Abuse protection** | an attempt limiter, in memory or Redis (shares counters with Python) |
| **Leak detection** | regexes for secret scanners, `findKeys`, gitleaks rules |
| **CLI** | `npx @nuhmanpk/generateapikey` |

## Quick start

```ts
import { generateApiKey, hashApiKey, verifyApiKey } from "@nuhmanpk/generateapikey";

const key = generateApiKey({ prefix: "sk", checksum: true }); // "sk-Xr4…q9Tz2bKf1A"
const stored = await hashApiKey(key, process.env.PEPPER);    // store this, never the key

await verifyApiKey(key, stored, process.env.PEPPER);         // true (constant-time)
```

Key generation is synchronous. Anything that hashes, signs or verifies is `async`, because Web
Crypto is. Expiry options are in **minutes**, and every timestamp is in **unix seconds**, the same
as in Python.

## Runtimes

| Runtime | Status | Checked by |
|---|---|---|
| Node.js 22, 24 | ✅ | vitest: 411 tests (Node and Edge runs) |
| Node.js 20 | ✅ | smoke run of the built package |
| Bun | ✅ | smoke run of the built package |
| Deno | ✅ | smoke run of the built package |
| Cloudflare Workers (workerd) | ✅ | smoke run in Miniflare: 430 checks |
| Vercel Edge Runtime | ✅ | vitest `edge-runtime` environment |
| Browsers | ✅ | uses only `globalThis.crypto`, `TextEncoder` and `Uint8Array` |

The core imports no Node built-ins: no `crypto` module, no `Buffer`. Cloudflare Workers limits
PBKDF2 to 100,000 iterations, which is this library's default, so code hashes work there unchanged.

## Protect your API

```ts
import { APIKeyAuth, issueApiKey } from "@nuhmanpk/generateapikey";

// When a user creates a key:
const { key, hashed, hint } = await issueApiKey({ prefix: "sk", pepper: env.PEPPER });
await db.insert({ hashed, hint, userId, scopes: ["read:*"] }); // show `key` to the user once

// On every request:
const auth = new APIKeyAuth({
  lookup: (hashed) => db.findByHash(hashed), // gets the hash, never the raw key
  pepper: env.PEPPER,
  prefix: "sk",
  requireChecksum: true, // rejects typos before touching the database
});
```

Then use the adapter for your framework. Each one answers `401` (with `WWW-Authenticate`), `403`
or `429` with `{"detail": "..."}`, the same as the Python integrations.

<details open><summary><b>Hono</b> (Workers, Bun, Deno, Node)</summary>

```ts
import { apiKey } from "@nuhmanpk/generateapikey/hono";
app.use("/api/*", apiKey(auth, { exclude: ["/api/health"] }));
app.get("/api/admin", apiKey(auth, { scopes: ["admin"] }), (c) => c.json(c.get("apiKey")));
```
</details>

<details><summary><b>Express</b></summary>

```ts
import { apiKey } from "@nuhmanpk/generateapikey/express";
app.use("/api", apiKey(auth));                      // req.apiKey = the stored record
app.get("/admin", apiKey(auth, { scopes: ["admin"] }), handler);
```
</details>

<details><summary><b>Fastify</b></summary>

```ts
import { apiKeyPlugin, apiKey } from "@nuhmanpk/generateapikey/fastify";
await app.register(apiKeyPlugin, { auth });         // every route; request.apiKey
app.get("/admin", { preHandler: apiKey(auth, { scopes: ["admin"] }) }, handler);
```
</details>

<details><summary><b>Koa</b></summary>

```ts
import { apiKey } from "@nuhmanpk/generateapikey/koa";
app.use(apiKey(auth));                              // ctx.state.apiKey
```
</details>

<details><summary><b>Next.js</b> (middleware and route handlers)</summary>

```ts
// middleware.ts
import { apiKeyMiddleware } from "@nuhmanpk/generateapikey/next";
export const middleware = apiKeyMiddleware(auth, { exclude: ["/api/health"] });
export const config = { matcher: "/api/:path*" };

// app/api/items/route.ts
import { withApiKey } from "@nuhmanpk/generateapikey/next";
export const GET = withApiKey(auth, async (req, record) => Response.json({ owner: record.id }));
```
</details>

<details><summary><b>Any fetch handler</b> (Cloudflare Workers, Deno.serve, Bun.serve, SvelteKit, Remix, Astro…)</summary>

```ts
import { withApiKey } from "@nuhmanpk/generateapikey/web";
export default { fetch: withApiKey(auth, async (req, record) => Response.json({ hello: record.id })) };
```
</details>

### Scopes, rotation and a ready-made key store

```ts
import { KeyStore, SqlKeyStorage, APIKeyAuth } from "@nuhmanpk/generateapikey";

// Cloudflare D1 (better-sqlite3, node:sqlite and libSQL work the same way)
const store = new KeyStore(new SqlKeyStorage({
  all: async (sql, p) => (await env.DB.prepare(sql).bind(...p).all()).results,
  run: async (sql, p) => ({ lastInsertRowid: (await env.DB.prepare(sql).bind(...p).run()).meta.last_row_id }),
}), { pepper: env.PEPPER });

const { key, id } = await store.create("ci-bot", { prefix: "sk", scopes: ["read:*"], expiry: 60 * 24 * 90 });
const auth = new APIKeyAuth({ lookup: store.lookup, pepper: env.PEPPER, requiredScopes: ["read:users"] });
const next = await store.rotate(id, { prefix: "sk", graceMinutes: 24 * 60 }); // the old key works for 24 h more
await store.revoke(next.id);
```

The table uses the same schema as the Python `KeyStore`, so a Python service and a JS service can
share one `api_keys` table.

## MFA

```ts
import { generateTotpSecret, totpUri, findTotpStep, AttemptLimiter, SecretBox } from "@nuhmanpk/generateapikey";
import { qrSvg } from "@nuhmanpk/generateapikey/qr";

// Setup
const secret = generateTotpSecret();
const svg = qrSvg(totpUri(secret, "alice@example.com", "MyApp"));         // show it to the user
const box = await SecretBox.create(env.ENCRYPTION_KEY);
await db.saveTotp(user.id, await box.encrypt(secret, String(user.id))); // encrypted at rest

// Login
const limiter = new AttemptLimiter({ maxAttempts: 5, window: 15 * 60 });
if (!limiter.hit(user.id)) throw new Error("Too many attempts");
const step = await findTotpStep(await box.decrypt(row.totp, String(user.id)), code, { lastUsedStep: row.lastStep });
if (step !== null) await db.setLastStep(user.id, step);                  // stops replay of the same code
```

Recovery codes (`generateRecoveryCodes`, `hashRecoveryCode`, `verifyRecoveryCode`), email/SMS codes
(`generateOtp`, `hashOtp`, `verifyOtp`), Steam Guard codes and Google Authenticator migration URIs are
included too. See the [full reference](https://github.com/nuhmanpk/generate-api-key/blob/main/docs/js.md).

## Magic links and JWT

```ts
import { generateSignedToken, verifySignedToken, encodeJwt, decodeJwt, decodeJwtJwks } from "@nuhmanpk/generateapikey";

const link = await generateSignedToken(env.SECRET, { uid: 42 }, { purpose: "login", expiry: 15, context: sessionId });
await verifySignedToken(link, env.SECRET, { purpose: "login", context: sessionId });  // { uid: 42 } or null

const jwt = await encodeJwt({ sub: "42" }, env.JWT_SECRET, { issuer: "me", audience: "api" });
await decodeJwt(jwt, env.JWT_SECRET, { algorithms: ["HS256"], issuer: "me", audience: "api" });

// RS/PS/ES/EdDSA and post-quantum ML-DSA-44/65/87 take a PEM (PKCS#8, SPKI, PKCS#1, SEC1), a JWK or a CryptoKey
await decodeJwtJwks(token, await (await fetch(JWKS_URL)).json(), { algorithms: ["RS256"] });
```

A token that carries an `aud` claim is rejected unless you pass `audience` (RFC 7519 §4.1.3), or
`verifyAud: false` if you check it yourself. `typ: "at+jwt"` requires that header `typ`. Tokens with a
`crit` header, non-canonical base64url or a non-finite `exp`/`nbf`/`iat` are rejected; RSA keys under
2048 bits and public keys used as HS secrets throw.

## Cross-language compatibility

Both packages implement [spec v3](https://github.com/nuhmanpk/generate-api-key/blob/main/spec/SPEC.md).
The JS tests replay [`spec/vectors.json`](https://github.com/nuhmanpk/generate-api-key/blob/main/spec/vectors.json),
which is generated from the Python implementation. A live interop check also has each language make
fresh values and the other verify them.

```python
# Python service
from generateapikey import hash_api_key
stored = hash_api_key(key, PEPPER)          # "hmac-sha256$…"
```

```ts
// JS service, same database
await verifyApiKey(key, stored, PEPPER);     // true
```

| Value | Compatible |
|---|---|
| Key format, checksums, derived keys (secret + seed) | byte-identical |
| `hashApiKey`, PBKDF2 code hashes, recovery-code and OTP hashes | byte-identical |
| TOTP / HOTP / Steam codes, otpauth and migration URIs | byte-identical |
| Signed tokens, HS JWTs, SecretBox ciphertexts (given the same random bytes) | byte-identical |
| RS / PS / ES / EdDSA / ML-DSA JWTs | verify across languages |
| Redis limiter keys and script | shared counters |

The two APIs follow each language's conventions (`hash_api_key` in Python, `hashApiKey` in JS), but the
concepts and defaults are the same. There's a full [Python → JS name table](https://github.com/nuhmanpk/generate-api-key/blob/main/docs/js.md).

## Tests

Counts are vitest tests summed over the Node and Vercel Edge runs.

| Suite | Tests | What it covers |
|---|---:|---|
| Cross-language vectors | 118 (thousands of cases) | every format against Python's output (spec v3) |
| Hardening | 46 | `crit`, canonical base64url, non-finite numbers, `aud`/`iat`/`typ`, small RSA keys, JWK `use`/`alg`/`key_ops`, option validation |
| Unit tests | 60 | randomness (chi-square bias tests), limits, errors, key store |
| JWT with fresh keys | 38 | 13 algorithms (10 classical + ML-DSA-44/65/87) × every key format, algorithm confusion, small-key rejection |
| Fast paths | 20 | sync SHA/HMAC, base64url, `pyDumps` and key sampling fuzzed against Web Crypto and the old code |
| Framework adapters | 7 | real Hono, Express, Fastify, Koa and Next.js apps against one shared contract |
| QR encoder | 122 | matrices identical to Python's `qrcode` |
| Runtime smoke | 430 per runtime | the built package (last run: Node 24.11.1 and Cloudflare workerd) |
| Live interop (JS ⇄ Python) | 20 × 2 | fresh values made in one language, verified in the other |

That's **411 vitest tests**, plus **430 smoke checks** per runtime and **40 interop checks**. The
Python package has 504 tests of its own.

## Performance

Apple M3, Node 24.11.1, single thread. Higher is better. Reproduce the first table with `node bench/bench.mjs`;
the competitor numbers come from the same machine with each library's documented API.

| Operation | ops/s |
|---|---:|
| `generateApiKey()` | 3.25 M |
| `generateApiKey({ prefix, checksum })` | 1.54 M |
| `verifyApiKey` (HMAC with pepper) | 495 k |
| `deriveApiKey({ secret, seed })` | 210 k |
| `verifyTotp` (window 1) | 201 k |
| `hashOtp` (PBKDF2, 100k iterations, slow on purpose) | 108 |

Against the most used JS libraries:

| Operation | generateapikey | jose | jsonwebtoken |
|---|---:|---:|---:|
| HS256 sign | **218 k/s** | 41 k/s | 80 k/s |
| HS256 verify | **235 k/s** | 47 k/s | 63 k/s |
| RS256 verify (PEM string) | **33.5 k/s** | 19.0 k/s (import each call) / 35.9 k/s (key imported once) | 30.8 k/s |
| ES256 sign (PEM string) | **30.0 k/s** | 12.5 k/s (import each call) / 26.4 k/s (imported once) | 20.7 k/s |
| ML-DSA-65 sign / verify | 2.0 k / 8.0 k/s | 2.0 k / 8.7 k/s (imported once) | not supported |

Where others are faster, honestly:

- **TOTP:** otpauth validates a code in 1.7 µs and generateapikey in 4.9 µs. generateapikey checks
  every step in the window without stopping early and validates the input, so its timing doesn't
  depend on which step matched.
- **Random IDs:** nanoid makes a 21-character ID in 0.06 µs and generateapikey a 32-character key in
  0.30 µs. nanoid uses a 64-character alphabet with a bit mask; generateapikey supports any
  alphabet (base62, base58, …) with unbiased rejection sampling, prefixes and checksums.

Version 0.7.0 is 2.8–6.0× faster than 0.6.0 on the hashing, TOTP, signed-token and JWT paths (see the
[CHANGELOG](https://github.com/nuhmanpk/generate-api-key/blob/main/js/CHANGELOG.md)). Small HMAC and
SHA inputs now run synchronously in JS instead of paying about 11 µs per Web Crypto call.

## Security

All randomness comes from `crypto.getRandomValues`, with no modulo bias. Every secret comparison is
constant-time. Only hashes are stored, short codes use salted PBKDF2, and algorithms are pinned for
JWT. [SECURITY.md](https://github.com/nuhmanpk/generate-api-key/blob/main/SECURITY.md) goes through
each attack (prediction, brute force, a stolen database, timing, replay, algorithm confusion…) and
explains why it fails, along with what the library can't protect you from.

## CLI

```bash
npx @nuhmanpk/generateapikey -n 3 --prefix sk --checksum --hash
npx @nuhmanpk/generateapikey totp -a alice@example.com -i MyApp --qr
npx @nuhmanpk/generateapikey recovery --hash
npx @nuhmanpk/generateapikey --llms          # usage guide for AI coding agents
```

These are the same commands and flags as the Python CLI. Secrets can also be passed through
environment variables (`GENERATEAPIKEY_SECRET`, `GENERATEAPIKEY_PEPPER`, `GENERATEAPIKEY_TOTP_SECRET`)
or `-` for stdin.

## Documentation

- [Full JS API reference](https://github.com/nuhmanpk/generate-api-key/blob/main/docs/js.md): every export, low-level building blocks, units, errors
- [Wire-format spec](https://github.com/nuhmanpk/generate-api-key/blob/main/spec/SPEC.md)
- [Security model](https://github.com/nuhmanpk/generate-api-key/blob/main/SECURITY.md)
- [Guide for AI coding agents](https://github.com/nuhmanpk/generate-api-key/blob/main/js/llms.txt) (also `npx @nuhmanpk/generateapikey --llms`)
- [Python package](https://github.com/nuhmanpk/generate-api-key/blob/main/python/README.md) · [Changelog](https://github.com/nuhmanpk/generate-api-key/blob/main/js/CHANGELOG.md)

## License

[MIT](https://github.com/nuhmanpk/generate-api-key/blob/main/LICENSE)
