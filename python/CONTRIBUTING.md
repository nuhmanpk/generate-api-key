# Contributing

Thanks for helping! Bug reports, docs fixes, new framework adapters and features are all welcome.

## Setup

```bash
git clone https://github.com/nuhmanpk/generate-api-key
cd generate-api-key/python
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pre-commit install
```

## Checks (run these locally before pushing; GitHub Actions runs no tests)

```bash
pytest -q                 # all tests, all frameworks
ruff check . && ruff format --check .
mypy                      # strict
bandit -q -r generateapikey generateApiKey.py
```

JavaScript package, from the repo root (Node 24.7+ runs the ML-DSA tests; older Node skips them):

```bash
cd js
npm ci
npm run typecheck
npm test
npm run build && npm run test:smoke
```

Cross-language checks (from the repo root, after `npm run build`; Python needs the `crypto` extra):

```bash
python python/scripts/gen_vectors.py --check      # spec/vectors.json is up to date
node js/test/interop.mjs make > /tmp/js.json && python python/scripts/interop.py verify /tmp/js.json
python python/scripts/interop.py make > /tmp/py.json && node js/test/interop.mjs verify < /tmp/py.json
```

## Releases

The version lives in 4 places: `python/pyproject.toml`, `python/generateapikey/__init__.py`,
`js/package.json` and `js/src/index.ts` (`VERSION`). A test checks they match. Pushing a new
version to `main` is what triggers a PyPI release; the workflow skips versions already on PyPI.
The npm package is published by the maintainer.

## Guidelines

- **No runtime dependencies.** Anything third-party goes behind an optional extra and a lazy import.
- **Security first.** Use `secrets` for randomness and `utils.safe_equals` for comparisons. Verifiers must return False/None on bad input, never raise. Add a test with hostile input.
- **Framework adapters stay thin.** Logic belongs in `generateapikey/integrations/__init__.py`. Test each adapter against the real framework, guarded by `pytest.importorskip`.
- **Docs:** when you change the public API, update `python/README.md`, `python/generateapikey/llms-full.txt` (the guide AI agents read) and `python/CHANGELOG.md`. `python/tests/test_docs.py` fails if a documented import doesn't exist.
- Supports Python 3.9+.

## Security issues

Please report them privately. See [SECURITY.md](SECURITY.md).
