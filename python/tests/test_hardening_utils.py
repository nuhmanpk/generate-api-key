"""utils.py / crypto.py hardening and fast-path tests.

* PY-PERF-4: subkey is cached (bounded LRU) and computed with hmac.digest; every
  hash, derived key and code hash is byte-identical to the plain hmac.new reference.
* S10: strict parse of the stored PBKDF2 iteration count; code_needs_rehash.
* S12: SecretBox documents the AES-GCM random-nonce limit.
"""

from __future__ import annotations

import hashlib
import hmac
import random
import secrets
import string

import pytest

from generateapikey import generate_api_key, hash_api_key, verify_api_key
from generateapikey import utils as U
from generateapikey.utils import (
    KDF_ITERATIONS,
    _b64d,
    code_needs_rehash,
    derived_key,
    hash_code,
    subkey,
    verify_code,
)

# --------------------------------------------------------------------------- reference implementations


def _ref_subkey(secret: str, label: str) -> bytes:
    return hmac.new(secret.encode(), b"generateapikey.v1." + label.encode(), hashlib.sha256).digest()


def _ref_hash_api_key(key: str, pepper: str) -> str:
    data = key.encode("utf-8", "surrogatepass")
    return "hmac-sha256$" + hmac.new(_ref_subkey(pepper, "hash"), data, hashlib.sha256).hexdigest()


def _ref_derived_key(secret: str, seed: str, include: str, length: int, chars: str) -> str:
    key = _ref_subkey(secret, "derive")
    parts = [seed.encode(), include.encode(), b""]
    message = b"".join(len(p).to_bytes(4, "big") + p for p in parts)
    counter = 0

    def stream(n: int) -> bytes:
        nonlocal counter
        buf = bytearray()
        while len(buf) < n:
            buf += hmac.new(key, message + counter.to_bytes(8, "big"), hashlib.sha256).digest()
            counter += 1
        return bytes(buf)

    return U._sample(stream, length, chars)


def _rand_str(rng: random.Random, n: int) -> str:
    pool = string.printable + "éß漢字🔑"
    return "".join(rng.choice(pool) for _ in range(n))


# --------------------------------------------------------------------------- PY-PERF-4: subkey cache + hmac.digest


def test_subkey_matches_reference_and_separates_labels():
    assert subkey("a", "x") != subkey("a", "y")
    assert subkey("a", "x") != subkey("b", "x")
    rng = random.Random(1)
    for _ in range(300):
        secret, label = _rand_str(rng, rng.randint(1, 40)), rng.choice(["hash", "token", "derive", "code"])
        assert subkey(secret, label) == _ref_subkey(secret, label)


def test_subkey_cache_is_bounded_and_clearable():
    subkey.cache_clear()
    for i in range(200):
        subkey(f"tenant-pepper-{i}", "hash")
    info = subkey.cache_info()
    assert info.maxsize == 32 and info.currsize <= 32
    subkey.cache_clear()
    assert subkey.cache_info().currsize == 0
    # Still correct after eviction / clearing.
    assert subkey("tenant-pepper-0", "hash") == _ref_subkey("tenant-pepper-0", "hash")


def test_subkey_cache_hits_return_the_right_secret():
    subkey.cache_clear()
    a1, b1 = subkey("pep-a", "hash"), subkey("pep-b", "hash")
    a2, b2 = subkey("pep-a", "hash"), subkey("pep-b", "hash")
    assert a1 == a2 != b1 == b2
    assert subkey.cache_info().hits >= 2


def test_peppered_hash_matches_reference():
    rng = random.Random(2)
    for _ in range(500):
        key, pepper = _rand_str(rng, rng.randint(0, 60)), _rand_str(rng, rng.randint(1, 30))
        h = hash_api_key(key, pepper=pepper)
        assert h == _ref_hash_api_key(key, pepper)
        assert verify_api_key(key, h, pepper=pepper)
        assert not verify_api_key(key, h, pepper=pepper + "x")


def test_pepper_rotation_after_cache_clear():
    h = hash_api_key("k", pepper="old")
    subkey.cache_clear()
    assert verify_api_key("k", h, pepper="old")
    assert not verify_api_key("k", h, pepper="new")


def test_derived_key_matches_reference():
    rng = random.Random(3)
    charsets = [U.build_charset(c) for c in ("alphanumeric", "hex", "numeric", "base58", "crockford")]
    charsets.append("abc")  # 3 symbols: heavy rejection, several HMAC blocks
    for _ in range(300):
        secret, seed = _rand_str(rng, rng.randint(1, 20)), _rand_str(rng, rng.randint(1, 20))
        include = rng.choice(["", "user-42", _rand_str(rng, 5)])
        length, chars = rng.randint(1, 100), rng.choice(charsets)
        assert derived_key(secret, seed, include or None, length, chars) == _ref_derived_key(
            secret, seed, include, length, chars
        )


def test_generate_api_key_derived_is_deterministic():
    a = generate_api_key("server-secret", "user@example.com", length=40)
    subkey.cache_clear()
    assert generate_api_key("server-secret", "user@example.com", length=40) == a


def test_peppered_code_hash_matches_reference():
    h = hash_code("123456", pepper="pep", iterations=1_000)
    _, it, salt, digest = h.split("$")
    pre = hmac.new(_ref_subkey("pep", "code"), b"123456", hashlib.sha256).digest()
    assert hashlib.pbkdf2_hmac("sha256", pre, _b64d(salt), int(it)) == _b64d(digest)


def test_non_str_secret_still_fails_loudly():
    # lru_cache hashes its arguments: unhashable secrets raise TypeError (a
    # programming error either way, never a silent success).
    with pytest.raises(TypeError):
        subkey(["not", "a", "secret"], "hash")  # type: ignore[arg-type]


# --------------------------------------------------------------------------- S10: strict iteration count


def _fields(h: str) -> tuple[str, str]:
    _, _, salt, digest = h.split("$")
    return salt, digest


@pytest.mark.parametrize(
    "field",
    [
        " 1000",
        "1000 ",
        "+1000",
        "-1000",
        "1_000",
        "01000",
        "1000\n",
        "\t1000",
        "1e3",
        "0x3e8",
        "١٠٠٠",  # Arabic-Indic digits: int() accepts them
        "１０００",  # fullwidth digits
        "",
        "0",
        "999",  # below the 1,000 floor
        "10000001",  # above the 10M ceiling
        "100000000",  # 9 digits
    ],
)
def test_verify_code_rejects_non_canonical_iterations(field):
    h = hash_code("123456", iterations=1_000)
    salt, digest = _fields(h)
    assert verify_code("123456", h)
    assert verify_code("123456", f"pbkdf2-sha256${field}${salt}${digest}") is False


def test_verify_code_accepts_canonical_bounds():
    for it in (1_000, 1_001):  # small counts keep the test fast
        h = hash_code("42", iterations=it)
        assert h.split("$")[1] == str(it)
        assert verify_code("42", h)
    assert U._parse_iterations("1000") == 1_000
    assert U._parse_iterations("10000000") == 10_000_000
    assert U._parse_iterations("100000") == 100_000


def test_code_needs_rehash():
    old = hash_code("ABCDE12345", iterations=1_000)
    assert code_needs_rehash(old)  # default target is KDF_ITERATIONS
    assert not code_needs_rehash(old, iterations=1_000)
    assert code_needs_rehash(old, iterations=2_000)
    salt, digest = _fields(old)
    assert not code_needs_rehash(f"pbkdf2-sha256${KDF_ITERATIONS}${salt}${digest}")
    # Higher than the target also counts (e.g. after lowering the cost on purpose).
    assert code_needs_rehash(f"pbkdf2-sha256${KDF_ITERATIONS * 2}${salt}${digest}")


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "garbage",
        "sha256$abc",
        "pbkdf2-sha256$x$a$b",
        "pbkdf2-sha256$ 100000$a$b",
        "pbkdf2-sha256$100000$a",
        None,
        5,
        b"x",
    ],
)
def test_code_needs_rehash_never_raises(bad):
    assert code_needs_rehash(bad) is True  # type: ignore[arg-type]


def test_rehash_flow_upgrades_and_keeps_verifying():
    pepper = "pep"
    stored = hash_code("123456", pepper, iterations=1_000)
    assert verify_code("123456", stored, pepper)
    if code_needs_rehash(stored, iterations=2_000):
        stored = hash_code("123456", pepper, iterations=2_000)
    assert not code_needs_rehash(stored, iterations=2_000)
    assert verify_code("123456", stored, pepper)


# --------------------------------------------------------------------------- S12: AES-GCM nonce limit is documented


def test_secretbox_documents_nonce_limit():
    crypto = pytest.importorskip("generateapikey.crypto")
    for doc in (crypto.__doc__, crypto.SecretBox.__doc__):
        assert doc and "2**32" in doc and "800-38D" in doc
    box = crypto.SecretBox(crypto.generate_encryption_key())
    assert box.decrypt(box.encrypt(secrets.token_hex(8))) is not None
