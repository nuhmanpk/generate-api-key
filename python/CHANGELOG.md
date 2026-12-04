# Changelog

## 0.7.0

### Added
- Post-quantum JWT signatures: `encode_jwt` / `decode_jwt` / `decode_jwt_jwks` accept
  `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` (NIST FIPS 204, JOSE encoding per RFC 9964: empty
  context, raw signature, `AKP` JWKs). Keys are PEM PKCS#8/SPKI. Needs `cryptography>=48`
  (imported lazily; older versions raise `ImportError` only when an ML-DSA algorithm is used).
  Tokens verify in the npm package and vice versa.
- `decode_jwt(..., verify_aud=True, typ=None)`, also accepted by `decode_jwt_jwks`:
  `verify_aud=False` turns the audience check off (see Security); `typ="at+jwt"` requires that
  header `typ` (RFC 8725 §3.11 explicit typing; compared case-insensitively, `application/`
  prefix optional).
- `encode_jwt(..., headers={"typ": "at+jwt"})` now keeps a string `typ` header instead of forcing `"JWT"`, so explicitly
  typed tokens can be issued and then checked with the `typ` decode option.
- `utils.code_needs_rehash(hashed, iterations=KDF_ITERATIONS)`: true when a stored OTP/recovery
  code hash uses another iteration count (or is malformed). Call it after a successful verify and
  store a fresh hash, to move to a new count without breaking old hashes.
- `mfa.find_steam_step(secret, code, *, window=1, at=None, last_used_step=None)` and
  `verify_steam_code(..., last_used_step=None)`: replay protection for Steam Guard codes, like
  `find_totp_step`.
- `mfa.MAX_TOTP_WINDOW = 10` and `mfa.MAX_HOTP_LOOK_AHEAD = 100`.

### Changed
- JWTs up to 16384 characters are accepted (was 8192), so ML-DSA-87 tokens fit. Signed tokens
  (`verify_signed_token`) keep the 8192 limit.
- Wire-format spec v3 (`spec/SPEC.md`). v2 added the ML-DSA algorithms and the new JWT length
  limit; v3 adds the verification rules under Security. The only produced value
  that changes is a JWT header given a string `typ`, but some tokens and hashes
  that 0.6 accepted are now rejected, and some calls now raise (below).

### Security
Each item below **may reject tokens, codes or calls that 0.6 accepted**; the ones marked
*breaking* change the result for well-formed input from a correctly configured caller.
- **`decode_jwt` / `decode_jwt_jwks` no longer raise on hostile tokens.** A deeply nested JSON
  header (about 15 KB) raised `RecursionError` before any signature check, so any client could
  trigger a 500. Both now return `None`, the claims JSON is parsed only after the signature
  verifies, and `decode_jwt_jwks` enforces the 16384-character limit before parsing anything
  (the same class as Authlib CVE-2025-61920).
- **JWT segments must be UTF-8** (RFC 7515 §2, RFC 7519 §7.2). UTF-16/UTF-32 header or claims
  JSON was accepted (via `json.detect_encoding`) though the npm package rejected it; both now
  reject it. One leading UTF-8 BOM is still ignored, as in JS.
- **`crit` headers are rejected** (RFC 7515 §4.1.11): a token whose header has `crit`, even
  `[]`, is invalid, because no JWS extensions are implemented. `encode_jwt(headers={"crit": ...})`
  raises `ValueError`. Same bug as PyJWT CVE-2026-32597 (GHSA-752w-5fwx-jx9f) and Authlib
  CVE-2025-59420.
- **NaN and Infinity.** `exp`, `nbf` and `iat` must be finite, non-boolean numbers. Before, an
  `exp` of `NaN`, `Infinity` or `1e400` never expired, in JWTs and in signed tokens. An integer too
  large for a float (which JavaScript reads as Infinity) also counts as non-finite. `NaN` and
  `Infinity` literals anywhere in a token are rejected (they aren't JSON), and `encode_jwt` /
  `generate_signed_token` raise `ValueError` instead of emitting them.
- **Canonical base64url only.** All three JWT segments must be unpadded, URL-safe and canonical
  (unused low bits zero). Before, `sig + "="`, `+`/`/`, inserted junk characters or a different
  last character still verified, so one token had many spellings and could dodge a denylist keyed
  on the token string. This removes the "Python-only" leniency the v2 spec listed.
- **Public keys are refused as HMAC secrets** (*breaking* for misconfigured callers). An HS
  secret, and the secret of `generate_signed_token` / `verify_signed_token`, that starts (after
  whitespace) with `-----BEGIN`, `ssh-rsa`, `ssh-ed25519`, `ecdsa-sha2-` or `{"kty"` raises
  `ValueError`. A public key used as an HMAC secret lets anyone forge tokens: the root cause of
  CVE-2022-29217 (PyJWT), CVE-2024-33663 (python-jose) and CVE-2024-37568 (Authlib).
- **Audience** (*breaking*). A token with an `aud` claim is rejected unless you pass `audience`
  (RFC 7519 §4.1.3), so a token issued for another service of the same issuer can't be replayed at
  yours. If you check `aud` yourself, pass `verify_aud=False`. `aud: null` counts as absent.
- **`iat`**, if present, must be a finite number. A future `iat` is still accepted (rejecting it
  only causes clock-skew false rejects).
- **RSA keys under 2048 bits no longer verify** (*breaking* for legacy issuers). `decode_jwt`
  raises `ValueError`, as signing already did (RFC 7518 §3.3). In `decode_jwt_jwks` such keys are
  skipped.
- **JWKS keys are filtered by `use`, `alg` and `key_ops`** (RFC 7517 §4.2-4.4). A JWK with `use`
  other than `"sig"`, an `alg` other than the token's (`"Ed25519"` counts as `"EdDSA"`, RFC 9864),
  or a `key_ops` without `"verify"` is skipped. Before, an encryption key (`use: "enc"`) or an
  RS256-only key could verify a PS256 token.
- **Attacker-chosen algorithms no longer raise.** With several algorithms pinned, a token whose
  header picks one the key can't do returns `None`. Before, it raised `ValueError`, as did
  `decode_jwt_jwks` when a token without a `kid` met a JWKS with keys of another type. With one
  pinned algorithm a wrong key still raises (a configuration error). `decode_jwt_jwks` now also
  validates every entry of `algorithms`, not only the first.
- **Option validation** (*breaking* for out-of-range values). `leeway` must be a finite number
  `>= 0` (`NaN` or `inf` accepted any expired token). TOTP/Steam `window` must be an integer in
  0..10 and HOTP `look_ahead` in 0..100; before, a huge window made a random 6-digit code likely to
  pass, and a negative one silently returned `None`. Out-of-range values raise `ValueError`.
- **Steam Guard replay protection** (`last_used_step`, `find_steam_step`). Steps before the Unix
  epoch are skipped instead of raising `struct.error`.
- **Stored PBKDF2 iteration counts are parsed strictly** (`[1-9][0-9]{3,7}`, still within
  1,000..10,000,000). `int()` accepted `" +1_000 "` and non-ASCII digits, and the JS package parsed
  differently. `hash_code` always wrote canonical counts, so only edited or corrupted hashes are
  affected. The default stays at 100,000 iterations (Cloudflare Workers' cap); use
  `code_needs_rehash` to move to another count.
- `SecretBox` documents the AES-GCM random-nonce limit (NIST SP 800-38D §8.3): at most 2**32
  encryptions per key, counted across every process sharing it. Rotate with `old_keys` /
  `rotate()` well before that. No format change.
- `subkey()` results are cached (bounded `functools.lru_cache`, 32 entries; see Performance). A
  rotated-out secret stays in the cache until evicted; call `utils.subkey.cache_clear()` to drop
  it at once. A non-string secret now raises `TypeError` (was `AttributeError`).

### Performance
Apple M3, single thread, 0.6.0 and 0.7.0 measured back to back on the same machine (Python 3.11, cryptography 51; best of 7 × 20,000 calls; µs per call, lower is better):

| Operation | 0.6.0 | 0.7.0 | Speed-up |
|---|--:|--:|--:|
| `hash_api_key` with a pepper | 2.67 | 1.19 | 2.2× |
| `verify_totp` (window 1) | 12.86 | 6.10 | 2.1× |
| `totp_uri` | 5.02 | 2.51 | 2.0× |
| `verify_api_key` with a pepper | 3.01 | 1.57 | 1.9× |
| `encode_jwt` HS256 | 5.59 | 3.33 | 1.7× |
| `generate_api_key(secret, seed)` | 5.57 | 3.74 | 1.5× |
| `generate_signed_token` / `verify_signed_token` | 6.41 / 5.56 | 4.47 / 3.88 | 1.4× |
| `decode_jwt` HS256 (now with the stricter checks) | 6.53 | 5.29 | 1.2× |

- Parsed PEM keys are cached (`functools.lru_cache`, 64 entries, the same size as the npm package's
  cache). Before, every asymmetric `encode_jwt` / `decode_jwt` re-parsed the PEM, and loading an
  RSA-2048 PEM takes about 47 ms, so `RS256` signing ran at 38 tokens/s. It now runs at the speed
  of the RSA operation itself: 2,355 tokens/s (62×), the same as PyJWT and joserfc with pre-parsed
  keys. `RS256` verifying went from 30,524 to 48,992/s.
- How: faster base32 decode and a reused keyed HMAC state for TOTP/HOTP; the otpauth query built
  directly (byte-identical); pre-built JSON encoders, a cached default JWT header and one-shot
  `hmac.digest`; cached per-purpose subkeys (bounded LRU); hash/padding objects resolved once per
  algorithm.

### Repository
- The repository is now a monorepo: this package lives in `python/`, and its JavaScript/TypeScript
  sibling is published to npm as [`@nuhmanpk/generateapikey`](https://www.npmjs.com/package/@nuhmanpk/generateapikey)
  under the same version number. Both are wire-compatible: keys, hashes, codes, tokens, JWTs and
  ciphertexts made in one language verify in the other.
- `spec/SPEC.md` documents every format and algorithm (spec v3). `spec/vectors.json` is generated
  from this package by `scripts/gen_vectors.py`, and `tests/test_vectors.py` runs it. `--check` fails if
  the file is out of date. `scripts/interop.py` checks values made by the JS package.
- The release process changed: every push to `main` that changes `python/` uploads a new version
  to PyPI (skipped when that version is already published) with a PyPI API token (`TWINE_TOKEN`
  secret) instead of Trusted Publishing. The npm package is published by the maintainer from a
  local machine, and `python.yml`, `js.yml`, `interop.yml` and `js-release.yml` were removed. Tests
  run locally, not in GitHub Actions: before a release, 498 tests pass and ruff, mypy (strict) and
  bandit are clean.
- `npm audit` on the JS package's dev dependencies reports 0 vulnerabilities (`undici`, `ws` and
  `sharp`, pulled in by Miniflare, are pinned with `overrides`). Neither package has runtime dependencies.
- README links are absolute, so they also work on the PyPI page.

## 0.6.0

### Added
- `encode_jwt` / `decode_jwt`: standard JWTs with pinned algorithms, `exp`/`nbf`/`iss`/`aud` checks and no `alg: none`. Supports HS256/384/512, and RS256/384/512 and ES256/384/512 with PEM keys via the `crypto` extra. HS* and RS*/ES* can't be mixed in one decode (algorithm-confusion guard). Interoperates with PyJWT.
- Key scopes: `has_scope`, `has_all_scopes`, `has_any_scope`, `parse_scopes`, and `APIKeyAuth(required_scopes=...)` / `authenticate(key, scopes=...)` (403 when a valid key lacks a scope).
- `generateapikey.keystore`: `KeyStore` (SQLite, standard library) with create, lookup, list, revoke, last-used and rotation, plus `rotate_api_key` for your own database.
- Leak detection: `key_pattern`, `find_keys` and `scanning.gitleaks_rule`.
- JWT: PS256/384/512, EdDSA and `decode_jwt_jwks` (JWKS verification, `kid` only selects among trusted keys).
- MFA: `steam_code` / `verify_steam_code` (Steam Guard style codes) and `google_migration_uri` (Google Authenticator import).
- Tests: Hypothesis property and fuzz tests, a chi-square uniformity test (with a modulo-bias control), coverage reporting in CI.
- `generate-api-key --agent-rules` prints a snippet for `AGENTS.md` / `CLAUDE.md` / `.cursor/rules` that tells coding agents to use this library. Agent-facing docs (`llms.txt`, the LLM guide, the skill, `context7.json`) now include a "when to use" decision table, and PyPI keywords cover agent and JWT/scopes searches.
- New animated product tour `assets/tour.svg`, shown in the README.
- `benchmarks/compare.py` and a feature and speed comparison against secrets, pyotp, itsdangerous, PyJWT, shortuuid and nanoid in the README.

### Performance
- `generate_api_key()` is about 2× faster (5.8 → 2.8 µs): the resolved alphabet is now cached instead of rebuilt on every call.

### Fixed
- CI: Django extras on Python 3.9, UTF-8 doc reads on Windows, import-order lint.

## 0.5.0

### Renamed
- The package is now **`generateapikey`** (lowercase), both on PyPI and as the import name. PyPI treats names case-insensitively, so `pip install generateApiKey` still works. `import generateApiKey` (including submodules) keeps working through an alias module that emits a `DeprecationWarning`.

### Security
Fixes from an internal review. The issues below were found in this release's code before it was published:
- **Attacker input could crash verification.** `verify_totp`, `verify_hotp`, `verify_checksum` and `verify_signed_token` raised `TypeError` on non-ASCII input (e.g. `١٢٣٤٥٦`), which surfaced as an HTTP 500. All verifiers now return False/None on any input.
- **`AttemptLimiter` could be bypassed with parallel requests.** The new atomic `hit()` counts an attempt before verification, and the docs now use it.
- **`AttemptLimiter` memory and CPU DoS.** It was O(n) per call after 100k keys and unbounded. It is now capped by `max_keys` with O(1) amortized eviction (expired entries first).
- **Short codes were stored with fast unsalted SHA-256.** OTPs reversed instantly from a leaked hash. OTPs and recovery codes now use salted PBKDF2-SHA256 (100k iterations, format `pbkdf2-sha256$...`).
- **Domain separation.** Tokens, hash peppers and derived keys use independent subkeys, so reusing one server secret can't forge across features.
- **Stricter inputs:**
  - Empty peppers are rejected (they silently disabled the pepper before).
  - TOTP secrets under 80 bits are rejected.
  - Token secrets must be at least 16 characters.
  - TOTP/HOTP `digits` is capped at 8, per the RFC.
  - `:` is rejected in otpauth issuer/account.
  - `inf`/`NaN` expiry is rejected.
  - OTP `charset` is validated.
  - Integer codes keep their leading zeros.
  - Recovery codes must be at least 8 characters.
- **`repr(ApiKey)` is redacted** so keys don't leak into logs and tracebacks.
- **CLI secrets** can be passed via stdin (`-`) or `GENERATEAPIKEY_SECRET`, `GENERATEAPIKEY_PEPPER` and `GENERATEAPIKEY_TOTP_SECRET`, instead of argv.
- **CI hardening:**
  - Read-only default permissions.
  - The release workflow runs the full test suite and `twine check` before uploading.
  - A bandit scan runs on every push.
  - Dependabot is enabled.
  - `SECURITY.md` has been added.

### Added: production extras
- **More frameworks:** Sanic, aiohttp, Quart and Falcon (WSGI and ASGI), each tested against the real framework.
- **Rotation:**
  - Django `AbstractAPIKey.rotate(grace=...)` keeps the old key valid during a grace period.
  - Pepper rotation via `APIKeyAuth(previous_peppers=..., on_rehash=...)`, plus the Django `rehash_model()` hook.
- **Session-bound tokens:** `generate_signed_token(..., context=session_id)` and the matching `verify_signed_token(..., context=...)`. A leaked link fails outside the session that requested it.
- **`generateapikey.crypto`** (`[crypto]`): `SecretBox` encrypts TOTP and other secrets at rest. AES-256-GCM, associated data, key rotation.
- **`generateapikey.limiters`** (`[redis]`): `RedisAttemptLimiter` and `AsyncRedisAttemptLimiter` share atomic counters across processes. `APIKeyAuth` accepts sync or async limiters.
- **Segment-aware `exclude` matching:** `/health` no longer also excludes `/healthz`.
- **Tooling:**
  - Strict mypy across the core and ruff lint and format.
  - pre-commit config, plus a `dev` extra.
  - CI tests Python 3.9–3.14 on Linux, macOS and Windows, adds a zero-dependency job, and runs ruff, mypy and bandit.
- **Repo:** `examples/` (a full FastAPI app run in CI, and a Django quickstart), `benchmarks/bench.py`, CONTRIBUTING.md, and issue/PR templates.

### Added: framework integrations
- `generateapikey.integrations` holds the framework-agnostic core:
  - `APIKeyAuth` handles header/Bearer extraction, prefix and checksum pre-checks, hash-only lookup, revoked/expired checks, optional rate limiting and an `on_success` hook. Lookups can be sync or async.
  - `issue_api_key()` returns the key, its hash and a display hint.
- Adapters, each as an optional extra:
  - **FastAPI**: `APIKeyDependency`, with an OpenAPI security scheme.
  - **Starlette**: `APIKeyBackend`.
  - **Django**: `AbstractAPIKey` model with `create_key`, `api_key_required` for sync and async views, `APIKeyMiddleware`, `model_lookup` and `touch_last_used`.
  - **Django REST Framework**: `APIKeyAuthentication` and `HasAPIKey`.
  - **Flask**: `require_api_key` and `FlaskAPIKey`.
  - **Litestar**: `api_key_middleware`.
- Each adapter is tested against the real framework.

### Added: MFA
- **TOTP / HOTP** (RFC 6238 / 4226) in `generateapikey.mfa`: `generate_totp_secret`, `totp`, `totp_now`, `verify_totp`, `find_totp_step` (replay protection), `hotp`, `verify_hotp`, `totp_uri` and `hotp_uri` (`otpauth://` URIs for QR setup). Supports SHA-1/256/512, 6–10 digits and custom periods. Tested against the official RFC test vectors.
- **Recovery codes**: `generate_recovery_codes`, `hash_recovery_code`, `verify_recovery_code`. Crockford base32, single use, tolerant of case, dashes and look-alike characters.
- **Email/SMS one-time codes**: `generate_otp`, `hash_otp`, `verify_otp`.
- **Signed tokens** for magic links, email verification and password resets, in `generateapikey.tokens`: `generate_signed_token`, `verify_signed_token`. HMAC-SHA256, with expiry, purpose binding and a unique `jti`.
- **`AttemptLimiter`**: thread-safe, in-memory brute-force guard.
- **QR codes** (`pip install "generateapikey[qr]"`): `qr_svg`, `qr_png`, `qr_ascii` in `generateapikey.qr`.
- CLI subcommands: `totp` (with `--qr`), `code`, `recovery`, `otp`, `token`. A `generateapikey` command alias is also installed.

### Added: AI coding agent support
- `llms.txt` index and a full `llms-full.txt` guide. The guide ships in the wheel and is printed by `generate-api-key --llms`.
- A drop-in Agent Skill (`skills/generateapikey/SKILL.md`), `AGENTS.md` for contributors, and `context7.json`.
- Tests that fail if the documented imports drift from the real API.

### Added: API keys
- `checksum=True`: appends a 6-char CRC32 (base62) to the key. Check it offline with `verify_checksum()`.
- `hash_api_key()` / `verify_api_key()`: SHA-256 storage hashing, with optional HMAC pepper and constant-time verification. `ApiKey.hash()` is a shortcut.
- `generate_api_keys(count, ...)` for batches.
- `entropy_bits()`, the `min_entropy=` option, and `WeakKeyWarning` for random keys below 128 bits.
- `expiry` accepts a `timedelta` or fractional minutes.
- `ApiKey.expires_in` and `ApiKey.expires_at_datetime`. `ApiKey` now pickles with its expiry and has an informative `repr`.
- `dash_char=` option.
- New charsets: `base32`, `crockford`, `unambiguous`.
- `generate-api-key` command-line tool (also `python -m generateApiKey`).
- `__version__`, `py.typed`, a test CI matrix (3.9–3.13, Linux/macOS/Windows), and `pyproject.toml`.

### Changed
- **Derived keys (`secret` + `seed`) are now deterministic**: the same inputs give the same key. Previously a random salt and a timestamp made every call different, so the secret had no effect on the result. The legacy `generateApiKey()` keeps its old one-key-per-call behaviour.
- Character sampling uses rejection sampling, so it is unbiased. It is also about 20× faster.
- Removed the unused `cryptography` dependency. The package now has zero dependencies.

### Fixed
- Modulo bias in derived keys: some characters were about 25% more likely.
- Duplicate characters in a custom charset skewed the output.
- `expiry=0` was silently ignored, and negative expiry was accepted.
- Empty `secret`/`seed` strings silently fell back to random keys.
- `include` without `secret`/`seed` was silently ignored.
- `case="lower"`/`"upper"` on `base58` re-introduced look-alike characters.

### Deprecated
- `is_token_valid()`: no API ever produced the token format it checks. Use `ApiKey.is_expired` instead.
