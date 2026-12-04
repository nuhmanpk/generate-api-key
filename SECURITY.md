# Security

This page covers both packages: `generateapikey` on [PyPI](https://pypi.org/project/generateapikey/)
and on [npm](https://www.npmjs.com/package/@nuhmanpk/generateapikey). They implement the same algorithms
([spec](https://github.com/nuhmanpk/generate-api-key/blob/main/spec/SPEC.md)), so everything
below applies to both.

## Reporting a vulnerability

Please **do not** open a public issue. Report privately through
[GitHub Security Advisories](https://github.com/nuhmanpk/generate-api-key/security/advisories/new).
You should get a reply within 7 days. Fixes are released as soon as possible, for both packages
together, and credited unless you prefer otherwise.

## Supported versions

Only the latest release of each package receives security fixes. Both packages share one version
number.

---

## Why reading the source code doesn't help an attacker

The library is open source, and everything about how it works is published here and in the
[spec](https://github.com/nuhmanpk/generate-api-key/blob/main/spec/SPEC.md). That is deliberate.
The design follows Kerckhoffs's principle: **security rests only on secret values (random bytes, your
server secrets), never on the algorithm being hidden.** Knowing exactly how a key is built tells an
attacker the *format* of a key (prefix, length, alphabet, checksum), which is public anyway because
it's printed on every key. It doesn't narrow down *which* key.

The numbers, for a default key (`generate_api_key()` / `generateApiKey()`: 32 characters from 62):

| | |
|---|---|
| Possible keys | 62³² ≈ 2.27 × 10⁵⁷ (≈ 190 bits) |
| Guesses at 10¹² per second (a very large GPU farm against an offline hash) | ≈ 3.6 × 10³⁷ years on average |
| Online guesses against your API | limited by your rate limit; each wrong key costs a request |

For comparison, AES-128 is considered unbreakable at 128 bits. Every random key under 128 bits
triggers a warning, and `min_entropy` / `minEntropy` turns that into an error.

---

## Quantum computers

A large quantum computer would attack cryptography in two ways:

- **Shor's algorithm** breaks RSA and elliptic-curve signatures outright. Nobody has built a quantum
  computer that can do this, and RSA-2048 has not been publicly broken. But a token signed today
  could be forged later, once such a machine exists.
- **Grover's algorithm** speeds up brute-force search by at most a square root. That halves the
  security level of a hash or symmetric key at most, so 256-bit values keep about 128 bits.

Here is what that means for each primitive this library uses:

| Primitive | Used for | Attack | Security against a quantum computer |
|---|---|---|---|
| RSA (RS*/PS* JWTs) | JWT signatures | Shor | None. RSA-2048 is about 112 bits today. |
| ECDSA P-256 (ES256), Ed25519 (EdDSA) | JWT signatures | Shor | None. About 128 bits today. |
| ML-DSA-44/65/87 | JWT signatures | Designed to resist both | NIST categories 2, 3 and 5 (FIPS 204) |
| SHA-256, HMAC-SHA256 | Key hashes, derived keys, tokens, HS256 JWTs | Grover | About 128 bits with a 256-bit secret |
| PBKDF2-HMAC-SHA256 | Short-code hashes | Grover | Same as HMAC-SHA256; the real limit is the code length and your rate limit |
| AES-256-GCM | `SecretBox` | Grover | About 128 bits |

**Default API keys.** A default key has about 190 bits of entropy (62³² ≈ 2^190.5). Grover's square
root leaves about 2^95 steps, so about 95 bits of brute-force search on a quantum computer. Grover
also can't be split efficiently across many machines: running it on N machines only cuts the time
by √N, not N. That is still far beyond reach. If you want more margin, use a longer key
(`generate_api_key(length=64)` / `generateApiKey({ length: 64 })` gives about 381 bits, so about 190
bits against Grover).

**Signed JWTs.** If tokens must stay unforgeable for years, sign them with ML-DSA instead of
RSA/ECDSA/EdDSA. `encode_jwt` / `encodeJwt` supports `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87`
(NIST FIPS 204; JOSE encoding per RFC 9964). RSA, ECDSA and EdDSA stay supported for compatibility
with existing systems.

| | Public key | Signature | JWT size (example claims) | NIST category |
|---|---|---|---|---|
| ES256 (P-256), for comparison | 91 bytes | 64 bytes | 206 chars | none (classical only) |
| ML-DSA-44 | 1,312 bytes | 2,420 bytes | 3,353 chars | 2 |
| ML-DSA-65 | 1,952 bytes | 3,309 bytes | 4,538 chars | 3 |
| ML-DSA-87 | 2,592 bytes | 4,627 bytes | 6,296 chars | 5 |

The cost is size: an ML-DSA-65 token is about 22 times larger than an ES256 token. Check that it fits
your headers and cookies. ML-DSA needs `cryptography>=48` in Python, and a runtime whose Web Crypto
supports ML-DSA in JS (Node 24.7+, recent Chromium, Cloudflare Workers); otherwise it raises an
error instead of falling back.

---

## Attacks, one by one

Each row is something an attacker could try, and what stops it. "Both" means the Python and JS
packages behave the same way.

### Guessing or predicting keys

| Attack | Why it fails |
|---|---|
| **Predict the next key from earlier keys** (as with `Math.random()` or Python's `random`) | All randomness comes from the operating system's CSPRNG: Python's `secrets` module, and `crypto.getRandomValues` (Web Crypto) in JS. Their output is computationally independent of everything seen before, so a million leaked keys reveal nothing about the next one. `Math.random` and `random` are never used. |
| **Exploit modulo bias** (`byte % 62` makes some characters more likely) | Characters are chosen by **rejection sampling**: bytes that would skew the distribution are thrown away, so every character in the alphabet is exactly equally likely. Tests check the distribution statistically. |
| **Read leftover random bytes from memory** (JS) | JS draws random bytes in 4 KiB batches for speed. Each byte is handed out once and the pool slot is zeroed straight after it's used. |
| **Brute-force a key** | See the numbers above. The real limit is your rate limit: `APIKeyAuth(limiter=…)` answers 429 after repeated bad keys from one client. |
| **Recompute a derived key** (`generate_api_key(secret, seed)` / `deriveApiKey`) | Derived keys are HMAC-SHA256 of your server `secret`. Without the secret this is as hard as breaking HMAC-SHA256. Inputs are length-prefixed, so `("ab","c")` and `("a","bc")` can't collide. **The secret is the whole security**: keep it out of the database and the repo, and use a long random one (`generate_api_key(length=64)`). |

### Stolen database

| Attack | Why it fails |
|---|---|
| **Read API keys from a database dump** | Only `hash_api_key(key)` is stored, never the key. SHA-256 is one-way: there is no "decrypt". |
| **Crack the stored hashes offline** | Keys have about 190 bits of entropy, so a fast hash is enough (see the numbers above). Slow password hashes such as bcrypt exist for low-entropy human passwords; for random keys they would only slow down every request. With a **pepper** (`hash_api_key(key, pepper)`), hashes are HMAC-SHA256 under a secret that isn't in the database, so a dump alone can't even be checked against a guess. |
| **Crack OTP and recovery-code hashes** (only 10⁶ six-digit codes) | Short codes use **salted PBKDF2-SHA256 with 100,000 iterations**. The per-record random salt stops precomputed tables and stops one guess being tested against every row at once; the iterations make each guess expensive. Add a pepper and a leaked database alone is useless. Codes also expire (OTP, default 10 minutes) or are deleted after use (recovery codes). |
| **Read TOTP secrets** | TOTP secrets can't be hashed (the server needs them), so `SecretBox` encrypts them with AES-256-GCM. The encryption key lives in your environment or secret manager, not the database. `aad` binds each ciphertext to its user, so swapping encrypted values between rows fails decryption. |
| **Edit a stored code hash's iteration count** (for example `1e3`, `+1_000`, or a huge count to slow verification down) | The count is parsed strictly as plain decimal digits in 1,000–10,000,000, identically in both languages; anything else never verifies. `code_needs_rehash` / `codeNeedsRehash` tells you when to re-hash with a new count. |
| **Swap a hash between rows or algorithms** | Hashes are self-describing (`sha256$…`, `hmac-sha256$…`, `pbkdf2-sha256$…`). An un-peppered hash is never accepted when a pepper is configured, and the other way round, so an attacker can't downgrade a row. |

### Attacks on verification

| Attack | Why it fails |
|---|---|
| **Timing attack** (measure how long a compare takes to learn the key byte by byte) | Every comparison of a secret value is constant-time: `hmac.compare_digest` on bytes in Python, an XOR-accumulate loop with no early exit in JS. Loops that check several candidates (TOTP window, recovery-code list, HOTP look-ahead) check **all** of them, never stopping at the first match. |
| **Crash or confuse the verifier with odd input** (non-strings, Unicode, huge values) | Every `verify_*` / `verify*` function returns false for malformed input instead of raising, so it can't be turned into an oracle. Keys over 512 characters or with non-ASCII characters are rejected before any hashing or database lookup. |
| **Probe the database with junk keys** | `APIKeyAuth` checks prefix, length, ASCII and (optionally) the checksum *before* any lookup. A typo or a random string never reaches your database. |
| **Race the attempt limit** (send 100 parallel guesses before the counter updates) | `AttemptLimiter.hit()` counts the attempt **before** verification, as one atomic step (a lock in Python, a single synchronous call in JS). The Redis limiter is one atomic Lua script. Python and JS processes share Redis counters, because the key layout and script are identical. |
| **Replay a TOTP or Steam Guard code** | `find_totp_step` / `findTotpStep` (and `find_steam_step` / `findSteamStep`) return the matched time step. Store it and pass it back as `last_used_step` / `lastUsedStep`, and the same code (or an older one) is refused. |
| **Guess a code under a huge verification window** (a misconfigured `window=100000` accepts a random 6-digit code about 20% of the time) | `window` is capped at 10 steps and HOTP `look_ahead` at 100; larger, negative or non-integer values raise an error instead of silently widening (or closing) the check. |
| **Reuse a recovery code** | `verify_recovery_code` returns the matched hash. Delete it, and the code is gone. |

### Tokens and JWTs

| Attack | Why it fails |
|---|---|
| **Forge a magic-link or reset token** | Tokens are signed with HMAC-SHA256 under a purpose-specific subkey of your secret, which must be at least 16 characters. Changing one byte of the payload breaks the signature. |
| **Use a login token as a password-reset token** | Each token carries a `purpose` that verification checks, so a token made for one flow is rejected by another. |
| **Use a leaked link from another browser** | Pass `context` (session id, device cookie): it's signed into the token but never sent, so the link only works where that context is presented. |
| **`alg: none`** | It can never be created or accepted. |
| **Algorithm confusion** (HMAC-sign a token with the server's *public* RSA key) | The algorithms are pinned by your code, never read from the token header, and HMAC and RSA/EC algorithms can't be mixed in one call. With one pinned algorithm, a key of the wrong type or curve is an error, not a quiet failure; with several, a header that picks an algorithm the key can't do is just an invalid token. Text that looks like a public key (PEM, `ssh-…`, `ecdsa-sha2-…`, JWK JSON) is refused as an HMAC secret, closing the misconfiguration behind CVE-2022-29217 (PyJWT), CVE-2024-33663 (python-jose) and CVE-2024-37568 (Authlib). |
| **Small RSA keys** | RSA keys under 2048 bits are refused for signing and for verifying (RFC 7518 §3.3), and skipped in a JWKS. |
| **Smuggle a `crit` extension** (a gateway rejects the token, the backend accepts it) | No JWS extensions are implemented, so any header with `crit` is rejected (RFC 7515 §4.1.11), and `encode_jwt` / `encodeJwt` refuse to emit one. Same bug class as PyJWT CVE-2026-32597 (GHSA-752w-5fwx-jx9f) and Authlib CVE-2025-59420. |
| **Re-spell a token to dodge a denylist** (append `=`, use `+`/`/`, flip unused bits of the last character) | Every segment must be canonical, unpadded base64url, so a token has exactly one accepted spelling. (Revocation lists should still key on `jti`.) |
| **A token that never expires** (`"exp": NaN`, `Infinity`, `1e400`) | `exp`, `nbf` and `iat` must be finite numbers, `NaN`/`Infinity` literals aren't accepted as JSON, and the encoders refuse to emit them. Signed tokens follow the same rule. |
| **Replay a token issued for another service** (same issuer, different audience) | A token with an `aud` claim is rejected unless the verifier names its audience (RFC 7519 §4.1.3, RFC 8725 §3.9). `verify_aud=False` / `verifyAud: false` is an explicit opt-out. `typ="at+jwt"` (RFC 8725 §3.11) separates token kinds signed by one key. |
| **Expired or not-yet-valid JWTs** | `exp` is required by default and `nbf` is checked; `iss` is checked when you pass it. `leeway` only allows the clock skew you choose, and must be a finite number ≥ 0 (a `NaN` leeway would accept every expired token). |
| **Swap a JWKS key** | The `kid` only *selects* among keys you already trust. A token whose `kid` matches nothing is rejected. Keys whose `use`, `alg` or `key_ops` say they aren't for verifying that algorithm (for example an encryption key) are skipped (RFC 7517 §4.2–4.4). |
| **Crash the verifier with deeply nested JSON** (a 15 KB header of nested arrays) | The JSON parse can't raise out of `decode_jwt` / `decode_jwt_jwks`: it returns `None`. Claims are parsed only after the signature verifies, and both JWT decoders cap the token at 16,384 characters before parsing anything (the class of Authlib CVE-2025-61920). |
| **Record tokens today, forge them later with a quantum computer** | RSA, ECDSA and EdDSA signatures would fall to Shor's algorithm. Sign with `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87` (FIPS 204) for tokens that must stay unforgeable. See [Quantum computers](#quantum-computers). |
| **Swap the ML-DSA parameter set** (verify an ML-DSA-87 token as ML-DSA-44, or the other way round) | The `alg` is pinned by your code like every other algorithm. A key of a different parameter set is an error, not a quiet failure. |
| **Oversized token DoS** (send a huge JWT to burn CPU) | A JWT over 16,384 characters is rejected before any decoding or crypto, including in JWKS verification. Other signed tokens are capped at 8,192. |
| **Wear out an AES-GCM key** (random 96-bit nonces collide after enough messages) | NIST SP 800-38D §8.3 allows at most 2^32 encryptions per key with random nonces, counted across every process sharing the key. `SecretBox` documents the limit; rotate with `old_keys` / `oldKeys` and `rotate()` well before it. |

### One secret, many uses

| Attack | Why it fails |
|---|---|
| **Use a value from one feature in another** (for example, a key hash as a token signature) | One server secret is split into independent keys per purpose: `HMAC(secret, "generateapikey.v1." + purpose)` for `derive`, `hash`, `code` and `token`. Reusing one secret everywhere is safe: a value computed for one purpose is useless for any other. |

### Supply chain

| Attack | Why it fails |
|---|---|
| **Compromise a dependency** | Neither package has runtime dependencies. Python uses only the standard library (the `cryptography` package is needed only for the opt-in `crypto` extra). JS uses only Web Crypto, which is built into every runtime. |
| **Tamper with a release** | PyPI releases are built and uploaded by a GitHub Actions workflow ([py-release.yml](https://github.com/nuhmanpk/generate-api-key/blob/main/.github/workflows/py-release.yml)) on a push to `main`, using a PyPI API token stored as a repository secret. It does not use Trusted Publishing. The npm package is built and published by the maintainer from a local machine, with no provenance attestation. So there is no signed link from a published package back to this repository. Pin exact versions, and check hashes (`pip install --require-hashes`, `package-lock.json` integrity) so an unexpected change is caught. |
| **Vulnerable dev dependency** | Dev dependencies (test runners, build tools) are not shipped in either package. `npm audit` reports 0 vulnerabilities; vulnerable transitive dev dependencies (`undici`, `ws`, `sharp`) are pinned to fixed versions with `overrides` in `package.json`. |
| **Ship test keys** | No private key exists in the repository. Asymmetric test vectors are signed with throw-away keys that only ever exist in memory, and only the public keys are stored. Tests make fresh keys each run. |

---

## What this library can't protect you from

To use it safely, know where its responsibility ends:

- **Leaked server secrets.** Anyone with your `secret` can mint derived keys and tokens, and anyone
  with your pepper plus your database can test guesses offline. Keep both in an environment
  variable or secret manager, never in the database or the repo. Rotate them with
  `previous_peppers` / `previousPeppers` and `SecretBox(new_key, old_keys=[…])`.
- **A key that leaks on the client side** (committed to git, pasted in a log, sent over plain HTTP).
  A stolen key works until it's revoked. Give keys a recognizable prefix and a checksum so secret
  scanners find them (`key_pattern`, `gitleaks_rule`). Give them an expiry and scopes, and revoke
  them with the key store. Serve your API only over HTTPS.
- **Short codes without a rate limit.** A 6-digit code has a million values. Always put
  `AttemptLimiter` (or the Redis limiter) in front of OTP, TOTP and recovery-code checks.
- **A spoofed client IP.** The limiter keys on whatever client id you give it. `X-Forwarded-For` is
  set by the client unless a proxy you trust overwrites it. The adapters default to
  platform-provided values (`request.client`, `req.ip`, `CF-Connecting-IP`); configure your proxy
  settings (`trust proxy` in Express) to match your deployment.
- **The payload of signed tokens is readable.** It's signed, not encrypted. Don't put secrets in it.
- **A compromised server or runtime.** If an attacker can run code in your process, they can read
  secrets from memory. No library can prevent that.

## Primitives used

| Purpose | Primitive |
|---|---|
| Randomness | OS CSPRNG: Python `secrets`, JS `crypto.getRandomValues` |
| Key hashing | SHA-256; HMAC-SHA256 with a pepper |
| Key derivation, subkeys, tokens | HMAC-SHA256 |
| Short-code hashing | PBKDF2-HMAC-SHA256, 16-byte salt, 100,000 iterations |
| TOTP / HOTP | HMAC-SHA1/256/512 per RFC 4226 and RFC 6238 |
| Encryption at rest | AES-256-GCM, random 96-bit nonce, optional associated data; at most 2^32 encryptions per key |
| JWT | HS256/384/512, RS256/384/512, PS256/384/512, ES256/384/512, EdDSA (Ed25519), ML-DSA-44/65/87 (FIPS 204, RFC 9964) |
| Checksum (typo detection only, not security) | CRC-32 |

These are standard, widely reviewed primitives, provided by Python's standard library and the
runtime's Web Crypto. One exception: for inputs up to 1,024 bytes the JS package computes SHA-1,
SHA-256 and their HMACs with a small built-in implementation (`src/internal/sha.ts`), because a
Web Crypto call costs about 11 µs even for 32 bytes. It is checked against the FIPS 180-4, RFC 4231
and RFC 2202 vectors and a randomized differential test against `crypto.subtle`, it has no
secret-dependent branches or table lookups, and per-call keys are wiped after use. Larger inputs,
SHA-384/512, PBKDF2 and AES-GCM always use Web Crypto. No cipher is implemented by either package.

Python's `utils.subkey` caches up to 32 per-purpose subkeys (only your server chooses the
secrets, so an attacker can't fill or probe the cache). A rotated-out secret stays cached until
evicted; call `subkey.cache_clear()` after rotating if that matters to you.

## Verification

These checks are run locally before a release. GitHub Actions does not run tests.

| Check | Result |
|---|---|
| Python tests (pytest) | 504 pass; ruff, mypy (strict) and bandit clean |
| JS tests (vitest, Node and edge-runtime) | 411 pass |
| Built JS package smoke run | 430 checks pass on Node 24.11.1 and in Cloudflare workerd (Miniflare) |
| Cross-language vectors ([vectors.json](https://github.com/nuhmanpk/generate-api-key/blob/main/spec/vectors.json), spec v3) | Generated from Python; both test suites check them. Includes ML-DSA: 3 keys, 21 verify cases, 3 JWKS cases (verify-only, no private keys) |
| Live interop | 20/20 values made by JS verify in Python, and 20/20 made by Python verify in JS, including ML-DSA-44/65/87 |
| `npm audit` | 0 vulnerabilities |
