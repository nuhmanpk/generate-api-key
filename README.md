<p align="center">
<img src="https://raw.githubusercontent.com/nuhmanpk/generate-api-key/main/assets/hero.png" alt="generateapikey" width="600">
</p>

<h1 align="center">generateapikey</h1>

<p align="center">
<b>Secure API keys and MFA with zero dependencies, for Python and JavaScript.</b><br>
Keys, hashing, scopes, rotation, framework auth, TOTP/HOTP, recovery codes, OTPs, magic links, JWT and encryption at rest,<br>
on the same wire format in both languages.
</p>

<p align="center">
<a href="https://pypi.org/project/generateapikey/"><img src="https://img.shields.io/pypi/v/generateapikey?label=PyPI" alt="PyPI"></a>
<a href="https://www.npmjs.com/package/@nuhmanpk/generateapikey"><img src="https://img.shields.io/npm/v/@nuhmanpk/generateapikey?label=npm" alt="npm"></a>
<a href="https://pepy.tech/project/generateapikey"><img src="https://static.pepy.tech/badge/generateapikey" alt="PyPI downloads"></a>
<a href="https://www.npmjs.com/package/@nuhmanpk/generateapikey"><img src="https://img.shields.io/npm/dt/@nuhmanpk/generateapikey?label=npm%20downloads" alt="npm downloads"></a>
<img src="https://img.shields.io/badge/dependencies-0-brightgreen" alt="zero dependencies">
<a href="#post-quantum-jwts-new-in-070"><img src="https://img.shields.io/badge/post--quantum-ML--DSA%20%28FIPS%20204%29-6f42c1" alt="post-quantum: ML-DSA (FIPS 204)"></a>
<a href="https://github.com/nuhmanpk/generate-api-key/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT"></a>
</p>

<p align="center">
<img src="https://raw.githubusercontent.com/nuhmanpk/generate-api-key/main/assets/monorepo.svg" alt="The PyPI and npm packages both implement spec v2 and verify each other's output" width="900">
</p>

## Post-quantum JWTs (new in 0.7.0)

> [!IMPORTANT]
> **Quantum-safe signatures are here.** `encode_jwt` / `encodeJwt` now sign with **ML-DSA-44, ML-DSA-65
> and ML-DSA-87** (NIST FIPS 204, the JOSE encoding of RFC 9964), and tokens signed in one language verify in the other.
>
> RSA, ECDSA and Ed25519 signatures can all be broken by a large enough quantum computer, and in
> December 2026 eight large tech and AI companies [backed US guidance to move to NIST's
> post-quantum algorithms "as soon as possible"](https://www.cbc.ca/news/world/us-ai-tech-cryptography-joint-warning-9.7446062), and the NSA told National Security Systems to speed up the move. RSA-2048 has **not** been publicly broken;
> this release gives you the replacement before you need it.

| What you use | Quantum risk | What to do |
|---|---|---|
| JWT `RS*` / `PS*` / `ES*` / `EdDSA` (RSA, ECDSA, Ed25519) | broken by Shor's algorithm | move to `ML-DSA-65` |
| JWT `HS256/384/512`, key hashing, TOTP/HOTP, recovery codes, SecretBox (AES-256-GCM) | safe (symmetric; Grover only halves the strength) | nothing |

```python
# Python (needs cryptography>=48: pip install -U "generateapikey[crypto]" "cryptography>=48")
token = encode_jwt({"sub": "42"}, ML_DSA_PRIVATE_PEM, algorithm="ML-DSA-65")
claims = decode_jwt(token, ML_DSA_PUBLIC_PEM, algorithms=("ML-DSA-65",))
```

```ts
// TypeScript (Web Crypto with ML-DSA: Node 24.7+, Chromium, Cloudflare Workers)
const token = await encodeJwt({ sub: "42" }, mlDsaPrivateKey, { algorithm: "ML-DSA-65" });
const claims = await decodeJwt(token, mlDsaPublicKey, { algorithms: ["ML-DSA-65"] });
```

ML-DSA signatures are 2.4 to 4.6 KB, so these tokens are 3,353 to 6,296 characters (fine in an `Authorization`
header; ML-DSA-65 and ML-DSA-87 tokens are too big for a 4 KB cookie). Details: [Python](https://github.com/nuhmanpk/generate-api-key/blob/main/docs/python.md) ·
[JavaScript](https://github.com/nuhmanpk/generate-api-key/blob/main/docs/js.md) · [spec §10](https://github.com/nuhmanpk/generate-api-key/blob/main/spec/SPEC.md).

### By the numbers

JWTs signed and verified through the library API (`encode_jwt`/`decode_jwt`, `encodeJwt`/`decodeJwt`),
claims `{"sub":"42","scope":"read"}`, PEM keys. Apple M3, single thread, Python 3.11 + cryptography 51,
Node 24.11. Higher is better.

| Algorithm | Token chars | Python sign/s | Python verify/s | JS sign/s | JS verify/s |
|---|---:|---:|---:|---:|---:|
| `ML-DSA-65` (post-quantum) | 4,538 | 3,844 | 12,589 | 1,931 | 8,028 |
| `RS256` (RSA-2048) | 462 | 2,205 | 49,568 | 2,347 | 33,343 |
| `ES256` (P-256) | 206 | 50,345 | 20,984 | 30,309 | 17,161 |

- `ML-DSA-65` is NIST security category 3 (FIPS 204); JOSE encoding per RFC 9964.
- In Python, `ML-DSA-65` signs faster than `RS256` (3,844 vs 2,205 tokens/s). In JS it is a bit slower (1,931 vs 2,347).
- The cost is size: an `ML-DSA-65` token is 4,538 characters, about 22x an `ES256` token (206).
- Against other libraries on the same machine: HS256 JWTs are 2.2–3.7x faster than PyJWT, joserfc, authlib and
  python-jose, and 2.7–5.6x faster than jose and jsonwebtoken. Public-key JWTs match or beat them, and PyJWT
  and joserfc can't do ML-DSA at all. Full tables: [Python](https://github.com/nuhmanpk/generate-api-key/blob/main/python/README.md#speed) ·
  [JavaScript](https://github.com/nuhmanpk/generate-api-key/blob/main/js/README.md#performance).
- Live interop: 20/20 values made in JS verify in Python, and 20/20 made in Python verify in JS, including ML-DSA-44/65/87.
- Tests: 504 in Python, 411 in JS (vitest). Neither package has runtime dependencies.

### Stricter verification (0.7.0, spec v3)

Both packages were checked against RFC 8725 (JWT best practices), RFC 7515/7519 and past CVEs in
PyJWT, python-jose, jsonwebtoken and jose, with an attack script for each. 0.7.0 closes what it found.
These checks **may reject tokens that 0.6 accepted**:

- A JWT header with `crit` is rejected (RFC 7515 §4.1.11), and so is any signature that isn't the one
  canonical base64url encoding (closes signature malleability).
- A token with an `aud` claim is rejected unless you pass `audience` (or turn the check off explicitly).
  `exp`, `nbf` and `iat` must be finite numbers, and NaN or Infinity can't be encoded.
- RSA keys under 2048 bits are refused when verifying too, not only when signing. JWKS keys are skipped
  when their `use`, `alg` or `key_ops` say they aren't for verifying this algorithm.
- A PEM or SSH public key can't be used as an HMAC secret (the classic algorithm-confusion setup).
- A deeply nested JSON header no longer crashes the Python decoder (it returns `None`), and option values
  such as `leeway`, the TOTP `window` and the HOTP `look_ahead` are validated.
- New: an opt-in `typ` check, `code_needs_rehash` / `codeNeedsRehash` for raising PBKDF2 iterations,
  and replay protection for Steam codes.

Details: [Python CHANGELOG](https://github.com/nuhmanpk/generate-api-key/blob/main/python/CHANGELOG.md) ·
[JS CHANGELOG](https://github.com/nuhmanpk/generate-api-key/blob/main/js/CHANGELOG.md) ·
[SECURITY.md](https://github.com/nuhmanpk/generate-api-key/blob/main/SECURITY.md) ·
[spec](https://github.com/nuhmanpk/generate-api-key/blob/main/spec/SPEC.md).

## Pick your language

| | **Python** | **JavaScript / TypeScript** |
|---|---|---|
| Package name | `generateapikey` | `@nuhmanpk/generateapikey` (npm requires the scope) |
| Install | `pip install generateapikey` | `npm i @nuhmanpk/generateapikey` |
| Docs | [python/README.md](https://github.com/nuhmanpk/generate-api-key/blob/main/python/README.md) · [API reference](https://github.com/nuhmanpk/generate-api-key/blob/main/docs/python.md) | [js/README.md](https://github.com/nuhmanpk/generate-api-key/blob/main/js/README.md) · [API reference](https://github.com/nuhmanpk/generate-api-key/blob/main/docs/js.md) |
| Registry | [pypi.org/project/generateapikey](https://pypi.org/project/generateapikey/) | [npmjs.com/package/@nuhmanpk/generateapikey](https://www.npmjs.com/package/@nuhmanpk/generateapikey) |
| Version | 0.7.0 | 0.7.0 (always the same number) |

```python
# Python
from generateapikey import generate_api_key, hash_api_key, verify_api_key

key = generate_api_key(prefix="sk", checksum=True)
stored = hash_api_key(key, PEPPER)
verify_api_key(key, stored, PEPPER)            # True
```

```ts
// TypeScript
import { generateApiKey, hashApiKey, verifyApiKey } from "@nuhmanpk/generateapikey";

const key = generateApiKey({ prefix: "sk", checksum: true });
const stored = await hashApiKey(key, PEPPER);
await verifyApiKey(key, stored, PEPPER);       // true, and true for the Python hash too
```

## npm vs PyPI

Both packages have the same features and produce the same bytes. They differ only where the
languages do.

| | PyPI (`python/`) | npm (`js/`) |
|---|---|---|
| **Runtime** | Python 3.9 – 3.14 | Node.js 20+, Bun, Deno, Cloudflare Workers, Vercel Edge, browsers |
| **Crypto backend** | standard library (`secrets`, `hashlib`, `hmac`) | Web Crypto (`globalThis.crypto`) |
| **Runtime dependencies** | none (`cryptography` only for the optional `crypto` extra) | none |
| **Style** | `snake_case`, mostly synchronous | `camelCase`; hashing and signing are `async` (Web Crypto) |
| **Module format** | wheel + sdist, typed (`py.typed`) | ESM + CJS, `.d.ts` types, `sideEffects: false` |
| **API keys** (random, derived, prefix, checksum, expiry, 11 charsets) | ✅ | ✅ byte-identical |
| **Hashing** (SHA-256 / HMAC + pepper, PBKDF2 for codes) | ✅ | ✅ byte-identical |
| **Scopes, rotation, key store** | ✅ `KeyStore` on SQLite | ✅ `KeyStore` on any SQL driver (D1, SQLite, libSQL…) or in memory, same table |
| **Framework auth** | FastAPI, Starlette, Django, DRF, Flask, Litestar, Sanic, aiohttp, Quart, Falcon | Hono, Express, Fastify, Koa, Next.js, any fetch handler |
| **TOTP / HOTP / Steam, otpauth and migration URIs** | ✅ | ✅ byte-identical |
| **Recovery codes, email/SMS codes** | ✅ | ✅ byte-identical hashes |
| **Attempt limiter** | in memory + Redis | in memory + Redis (shares Python's counters) |
| **Signed tokens (magic links)** | ✅ | ✅ byte-identical |
| **JWT** HS / RS / PS / ES / EdDSA / ML-DSA (post-quantum), JWKS | ✅ (asymmetric needs the `crypto` extra) | ✅ built in |
| **SecretBox** (AES-256-GCM) | ✅ (`crypto` extra) | ✅ built in |
| **QR codes** | `qrcode` extra | built in (`@nuhmanpk/generateapikey/qr`), output identical to Python's |
| **Leak detection** (scanner regexes, gitleaks) | ✅ | ✅ same regex text |
| **CLI** | `generate-api-key` | `npx @nuhmanpk/generateapikey` (same commands) |
| **Tests** | 504 | 411 vitest, plus 430 smoke checks per runtime (Node, Bun, Deno, Workers) |
| **Key generation speed** | ~606 k keys/s | ~1.1 M keys/s (Node 24), ~1.9 M (Bun) |

Use whichever matches your stack, or both. A Python backend and a TypeScript edge worker can share
one key table, one pepper, one TOTP secret store and one Redis rate limit.

## How the two stay compatible

- **[spec/SPEC.md](https://github.com/nuhmanpk/generate-api-key/blob/main/spec/SPEC.md)** documents every format and algorithm: key layout, rejection
  sampling, derivation, checksums, hash formats, PBKDF2, TOTP, URIs, tokens, JWT, SecretBox and auth
  behaviour. It's versioned (currently v2). Python is the source of truth.
- **[spec/vectors.json](https://github.com/nuhmanpk/generate-api-key/blob/main/spec/vectors.json)** is generated from the Python implementation, with clock and
  randomness pinned. Both test suites replay it, and `gen_vectors.py --check` fails if regenerating it changes the file.
- **Live interop.** `python/scripts/interop.py` and `js/test/interop.mjs` have each package make fresh keys, hashes, codes, tokens,
  JWTs (with freshly generated RSA, EC, Ed25519 and ML-DSA keys) and ciphertexts, and the other package
  verify them.

## Security

The design depends only on secret values (OS randomness and your server secrets), never on the
code being hidden, so the code can be fully open. [SECURITY.md](https://github.com/nuhmanpk/generate-api-key/blob/main/SECURITY.md)
walks through each attack: predicting keys, brute force, a stolen database, timing, replay,
token forgery, algorithm confusion and supply chain. For each one it explains why it fails, and it
also covers what the library can't protect you from.

## Repository layout

```
python/        PyPI package: generateapikey/, tests/, scripts/ (vector generator, interop), examples/, benchmarks/
js/            npm package: src/ (core + integrations/), test/, bench/
spec/          SPEC.md and vectors.json (shared by both test suites)
docs/          full API references: python.md, js.md
assets/        images for the READMEs
.github/       py-release.yml: publishes to PyPI when python/pyproject.toml changes on main with a new version (tests run locally)
```

## Development

```bash
# Python
cd python && pip install -e ".[dev]"
pytest -q && ruff check . && mypy
python scripts/gen_vectors.py          # regenerate spec/vectors.json after a format change

# JavaScript
cd js && npm ci
npm run typecheck && npm test && npm run build && npm run test:smoke
```

See [AGENTS.md](https://github.com/nuhmanpk/generate-api-key/blob/main/AGENTS.md) for the
cross-language rules and [CONTRIBUTING.md](https://github.com/nuhmanpk/generate-api-key/blob/main/CONTRIBUTING.md)
for how to contribute.

## License

[MIT](https://github.com/nuhmanpk/generate-api-key/blob/main/LICENSE) © Nuhman Pk
