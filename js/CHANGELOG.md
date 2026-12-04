# Changelog

The npm package shares its version number with the Python package on PyPI. Both implement the same
wire-format spec, so a version of one is compatible with the same version of the other.

## 0.7.0

### Added
- Post-quantum JWT signatures: `encodeJwt` / `decodeJwt` / `decodeJwtJwks` accept `ML-DSA-44`,
  `ML-DSA-65` and `ML-DSA-87` (NIST FIPS 204, JOSE per RFC 9964) with PEM PKCS#8/SPKI keys, `AKP`
  JWKs or `CryptoKey`s. Uses Web Crypto only: works where the runtime implements ML-DSA (Node
  24.7+, recent Chromium, Cloudflare Workers) and throws `Error` elsewhere. Interoperates with the
  Python package.
- `decodeJwt` / `decodeJwtJwks` options `verifyAud` (default `true`; `false` turns the audience
  check off, see Security) and `typ` (e.g. `"at+jwt"`: requires that header `typ`, RFC 8725 §3.11;
  case-insensitive, `application/` prefix optional).
- `encodeJwt(..., { headers: { typ: "at+jwt" } })` now keeps a string `typ` header instead of forcing `"JWT"`, so explicitly
  typed tokens can be issued and then checked with the `typ` decode option.
- `codeNeedsRehash(hashed, iterations = KDF_ITERATIONS)`: true when a stored OTP/recovery code hash
  uses another iteration count (or is malformed). Call it after a successful verify and store a
  fresh hash.
- `findSteamStep(secret, code, { window, at, lastUsedStep })`, `verifySteamCode(..., { lastUsedStep })`
  and the `VerifySteamOptions` type: replay protection for Steam Guard codes, like `findTotpStep`.
- `MAX_TOTP_WINDOW` (10) and `MAX_HOTP_LOOK_AHEAD` (100).

### Changed
- JWTs up to 16384 characters are accepted (was 8192), so ML-DSA-87 tokens fit. Signed tokens keep
  the 8192 limit.
- Implements wire-format spec v3 (`SPEC_VERSION === 3`). v2 added ML-DSA and the new JWT length
  limit; v3 adds the verification rules under Security. The only produced value
  that changes is a JWT header given a string `typ`, but some tokens and hashes
  that 0.6 accepted are now rejected, and some calls now throw (below).
- Hashing and HMAC of inputs up to 1,024 bytes (SHA-1 and SHA-256) run in a small synchronous JS
  implementation (`src/internal/sha.ts`); larger inputs, SHA-384/512 and PBKDF2 still use Web
  Crypto. Output is identical (checked against the FIPS 180-4, RFC 4231 and RFC 2202 vectors and a
  differential test against `crypto.subtle`). Per-call TOTP/HOTP/Steam keys are wiped after use.

### Security
Each item below **may reject tokens, codes or calls that 0.6 accepted**; the ones marked
*breaking* change the result for well-formed input from a correctly configured caller. The Python
package makes the same changes, so both languages accept exactly the same tokens (spec v3).
- **`decodeJwtJwks` caps tokens at 16384 characters before parsing.** It parsed a 50 MB header
  (about 0.5 s) first (the same class as Authlib CVE-2025-61920). `decodeJwt` parses the claims only
  after the signature verifies.
- **`crit` headers are rejected** (RFC 7515 §4.1.11): a token whose header has `crit`, even `[]`,
  returns `null`; `encodeJwt` with `headers.crit` throws `RangeError`. Same bug as PyJWT
  CVE-2026-32597 (GHSA-752w-5fwx-jx9f) and Authlib CVE-2025-59420.
- **Non-finite times.** `exp`, `nbf` and `iat` must be finite numbers: `"exp": 1e400` parsed to
  `Infinity` and never expired, in JWTs and in signed tokens. `pyDumps` (used by `encodeJwt` and
  `generateSignedToken`) throws `RangeError` on `NaN`/`±Infinity` instead of emitting them.
- **Canonical base64url only.** All three JWT segments must be unpadded and canonical (unused low
  bits zero). Before, `sig + "="` or a different last character still verified, so one token had
  several spellings and could dodge a denylist keyed on the token string.
- **Public keys are refused as HMAC secrets** (*breaking* for misconfigured callers). An HS secret,
  and the secret of `generateSignedToken` / `verifySignedToken`, that starts (after whitespace)
  with `-----BEGIN`, `ssh-rsa`, `ssh-ed25519`, `ecdsa-sha2-` or `{"kty"` throws `RangeError`: the
  algorithm-confusion root cause of CVE-2022-29217, CVE-2024-33663 and CVE-2024-37568.
- **Audience** (*breaking*). A token with an `aud` claim returns `null` unless you pass `audience`
  (RFC 7519 §4.1.3). If you check `aud` yourself, pass `verifyAud: false` (combining it with
  `audience` throws). `aud: null` counts as absent.
- **`iat`**, if present, must be a finite number; a future `iat` is still accepted.
- **RSA keys under 2048 bits no longer verify** (*breaking* for legacy issuers): `decodeJwt`
  throws `RangeError` (PEM, JWK or `CryptoKey`), as signing already did; `decodeJwtJwks` skips them.
- **JWKS keys are filtered by `use`, `alg` and `key_ops`** (RFC 7517 §4.2-4.4): a JWK with `use`
  other than `"sig"`, an `alg` other than the token's (`"Ed25519"`, which Web Crypto exports,
  counts as `"EdDSA"`), or a `key_ops` without `"verify"` is skipped.
- With several algorithms pinned, only a key whose *type or curve* doesn't fit the header's
  algorithm gives `null`; an unparsable key or an RSA key under 2048 bits throws, as in Python.
- **Option validation** (*breaking* for out-of-range values): `leeway` must be a finite number
  `>= 0` (`NaN` accepted any expired token); TOTP/Steam `window` must be an integer in 0..10 and
  HOTP `lookAhead` in 0..100 (`RangeError` otherwise).
- **Steam Guard**: replay protection (`lastUsedStep`, `findSteamStep`); steps before the Unix epoch
  are skipped.
- **Stored PBKDF2 iteration counts are parsed strictly** (`^[1-9][0-9]{3,7}$`, still within
  1,000..10,000,000). `Number()` accepted `"1e5"`, `"0x186a0"` and whitespace, which Python
  rejected.
- `SecretBox` documents the AES-GCM random-nonce limit (NIST SP 800-38D §8.3): at most 2^32
  encryptions per key across every process sharing it; rotate well before that.
- **Fixed:** `decodeJwtJwks` without `algorithms` passed no algorithms on to `decodeJwt`, which then
  fell back to HS256, so every key failed and the default (`["RS256"]`) never worked.
- `npm audit` reports 0 vulnerabilities. The dev-only Miniflare dependencies `undici`, `ws` and
  `sharp` are pinned to fixed versions with `overrides` in `package.json`. The package still has no
  runtime dependencies.

### Performance
Apple M3, single thread, 0.6.0 and 0.7.0 measured back to back on the same machine (Node 24.11.1; best of 5 runs; µs per call, lower is better):

| Operation | 0.6.0 | 0.7.0 | Speed-up |
|---|--:|--:|--:|
| `hashApiKey` with a pepper | 8.45 | 1.41 | 6.0× |
| `verifyTotp` (window 1) | 28.10 | 5.08 | 5.5× |
| `verifyApiKey` with a pepper | 9.50 | 2.04 | 4.7× |
| `deriveApiKey` | 18.44 | 4.55 | 4.1× |
| `verifySignedToken` | 12.03 | 3.15 | 3.8× |
| `encodeJwt` HS256 | 12.85 | 3.71 | 3.5× |
| `generateSignedToken` | 11.72 | 3.47 | 3.4× |
| `decodeJwt` HS256 | 12.28 | 3.73 | 3.3× |
| `generateApiKey()` | 0.92 | 0.33 | 2.8× |

- Small HMAC/SHA inputs now run synchronously in JS: a Web Crypto call costs about 11 µs even
  for 32 bytes.
- Faster base64/base64url encode and decode (the decoder no longer exits early on a bad
  character), `isAscii`, and `pyDumps` string escaping.
- Key generation caches each alphabet's byte-to-character table, samples straight into a
  `Uint8Array` (consuming random bytes exactly as Python does) and wipes it afterwards; `utf8()`
  has a fast path for short strings.

### Repository
- The package is published to npm by the maintainer from a local machine (`npm run build && npm
  publish`), not from GitHub Actions, so releases carry no npm provenance attestation. The
  `js-release.yml`, `js.yml`, `interop.yml` and `python.yml` workflows were removed; the only
  workflow left uploads the Python package to PyPI with an API token on pushes to `main`.
- Tests run locally: 407 vitest tests (Node and Edge runtime), a smoke run of the built package
  (424 checks on Node 24.11 and in Cloudflare workerd), and live interop with Python (20/20 values
  verify in each direction).

## 0.6.0

The first npm release, published as `@nuhmanpk/generateapikey` (npm reserves the unscoped name): a TypeScript port of the Python `generateapikey` 0.6.0 with the same features
and wire formats (spec v1).

### Added
- API keys: `generateApiKey` (sync), `generateApiKeys`, `deriveApiKey` (secret + seed, identical to
  Python), `ApiKey` (value + `expiresAt`), checksums, 11 charsets, `entropyBits`, weak-key warnings.
- Storage: `hashApiKey` / `verifyApiKey` (SHA-256 / HMAC-SHA256 + pepper), `hashCode` / `verifyCode`
  (PBKDF2-SHA256), `timingSafeEqual`.
- Auth: `APIKeyAuth`, `issueApiKey`, `rotateApiKey`, `recordIsActive`, `pathExcluded`, scopes, and the
  adapters `@nuhmanpk/generateapikey/web`, `/hono`, `/express`, `/fastify`, `/koa`, `/next`. None of them
  imports its framework at runtime.
- `KeyStore` with `MemoryKeyStorage` and `SqlKeyStorage` (works with D1, better-sqlite3, node:sqlite and
  libSQL; same table as the Python `KeyStore`).
- MFA: TOTP/HOTP, Steam Guard, `totpUri` / `hotpUri`, `googleMigrationUri`, recovery codes, OTPs,
  `AttemptLimiter`, and `RedisAttemptLimiter` (same Lua script and keys as Python).
- Tokens: `generateSignedToken` / `verifySignedToken`, and `encodeJwt` / `decodeJwt` / `decodeJwtJwks`
  with HS, RS, PS, ES and EdDSA. Keys can be PEM (PKCS#8, SPKI, PKCS#1, SEC1), JWK or `CryptoKey`.
- `SecretBox` (AES-256-GCM with key rotation) and `generateEncryptionKey`.
- `@nuhmanpk/generateapikey/qr`: a zero-dependency QR encoder (`qrMatrix`, `qrAscii`, `qrSvg`, `qrPng`) whose
  output is identical to Python's `qrcode`.
- Leak detection: `keyPattern` (the same regex text as Python), `keyRegExp`, `findKeys`, `gitleaksRule`.
- CLI: `npx @nuhmanpk/generateapikey`, with the same commands and flags as the Python CLI. `llms.txt` is a guide for
  AI coding agents (`--llms`).
- ESM and CJS builds with type declarations, `sideEffects: false`, and only Web Crypto (Node 20+,
  Bun, Deno, Cloudflare Workers, Vercel Edge, browsers).

### Differences from Python
- Functions that hash, sign or verify are `async` (Web Crypto is). `SecretBox` is created with
  `await SecretBox.create(key, oldKeys)`.
- `decodeJwt` decodes base64url strictly, whereas Python accepts some malformed encodings.
  `decodeJwtJwks` skips JWKs of the wrong type instead of raising.
- `generateApiKey` only makes random keys; derived keys come from `deriveApiKey`. The legacy
  Python `generateApiKey()` coroutine has no JS counterpart.
