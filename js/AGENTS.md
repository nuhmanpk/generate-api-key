# AGENTS.md (js/)

Guidance for AI coding agents working **on** the npm package. To *use* it, read
[llms.txt](https://github.com/nuhmanpk/generate-api-key/blob/main/js/llms.txt). Repo-wide rules
are in the root `AGENTS.md`; the wire formats are in `spec/SPEC.md`.

```
src/index.ts        public exports, VERSION (keep equal to package.json and the Python version)
src/keys.ts         generation, sampling, derivation, checksums, hashing, PBKDF2
src/mfa.ts          TOTP/HOTP/Steam, URIs, migration, recovery codes, OTP, limiters
src/tokens.ts       signed tokens, JWT; src/internal/pem.ts parses PEM/DER for RS/PS/ES/EdDSA and
                    ML-DSA-44/65/87 (OIDs 2.16.840.1.101.3.4.3.17-19), and AKP JWKs (RFC 9964)
src/auth.ts         APIKeyAuth, issue/rotate, recordIsActive, pathExcluded
src/keystore.ts     KeyStore + Memory/Sql storage (same schema as Python)
src/integrations/   web hono express fastify koa next — types only, no framework imports
src/internal/       bytes (encodings, strict JWT base64url, constant-time compare, CRC32), webcrypto (pooled RNG,
                    key cache, HMAC/digest dispatch), sha (sync SHA-1/SHA-256/HMAC for inputs <= 1024 bytes;
                    larger inputs, SHA-384/512 and PBKDF2 stay on Web Crypto), pyjson
test/               vectors.test.ts (spec/vectors.json), core, jwt (fresh keys), adapters, qr, hardening
                    (spec v3 verification rules), fastpaths (sha.ts/base64/pyDumps vs references and subtle);
                    ML-DSA tests skip where Web Crypto lacks ML-DSA (Node < 24.7)
test/smoke.mjs      built package on Node 20 / Bun / Deno; workers.mjs runs it in workerd
test/interop.mjs    live JS <-> Python check (with python/scripts/interop.py)
```

```bash
npm ci
npm run typecheck   # core is checked WITHOUT Node types: no node:* / Buffer allowed in src/ (except cli.ts)
npm test            # vitest: node + edge-runtime projects
npm run build && npm run test:smoke && npm run test:workers
npm run lint:package
```

Rules:
- Zero runtime dependencies. Only `globalThis.crypto`, `TextEncoder`/`TextDecoder`, typed arrays.
- Randomness only via `randomBytes` in `internal/webcrypto.ts`; secret comparisons only via
  `safeEquals`/`bytesEqual`; verification loops never exit early.
- `internal/sha.ts` may branch only on public lengths, never on secret data; keep its vector and
  differential tests (test/fastpaths.test.ts) running in both vitest projects. Wipe per-call keys.
- Wire formats must match Python exactly. Change a format only together with the spec, the Python
  code and regenerated vectors.
- ML-DSA uses Web Crypto only (no fallback): where it is missing, throw an `Error`. When stripping
  private members from an AKP JWK, keep `alg`: Web Crypto checks it on import.
- Adapters stay thin: all logic is in `auth.ts`; every adapter passes the shared contract in
  `test/adapters.test.ts`.
- New public export → add to `src/index.ts`, JSDoc, tests, `README.md`, `llms.txt`, `docs/js.md`, `CHANGELOG.md`.
