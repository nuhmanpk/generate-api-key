"""MFA hardening and fast-path tests.

* Fast base32 decoder matches base64.b32decode exactly (RFC 4648 vectors + fuzz).
* find_totp_step / verify_hotp / steam fast paths match a straightforward reference.
* otpauth URIs are byte-identical to urlencode(quote_via=quote).
* window / look_ahead bounds; Steam replay protection via last_used_step.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import random
import string
import struct
import time
from typing import Any, Optional
from urllib.parse import quote, urlencode

import pytest

from generateapikey import mfa
from generateapikey.mfa import (
    MAX_HOTP_LOOK_AHEAD,
    MAX_TOTP_WINDOW,
    find_steam_step,
    find_totp_step,
    generate_totp_secret,
    hotp,
    hotp_uri,
    steam_code,
    totp,
    totp_uri,
    verify_hotp,
    verify_steam_code,
    verify_totp,
)

RFC_SECRET = base64.b32encode(b"12345678901234567890").decode()
_ALGS = {"sha1": hashlib.sha1, "sha256": hashlib.sha256, "sha512": hashlib.sha512}


def _ref_b32(s: str) -> Optional[bytes]:
    try:
        return base64.b32decode(s + "=" * (-len(s) % 8))
    except Exception:
        return None


def _ref_hotp(raw: bytes, counter: int, digits: int, alg: str) -> str:
    mac = hmac.new(raw, struct.pack(">Q", counter), _ALGS[alg]).digest()
    off = mac[-1] & 0x0F
    return str((struct.unpack(">I", mac[off : off + 4])[0] & 0x7FFFFFFF) % 10**digits).zfill(digits)


def _ref_find_totp_step(
    secret: Any,
    code: Any,
    *,
    window: int,
    period: int,
    digits: int,
    algorithm: str,
    at: float,
    last_used_step: Optional[int],
) -> Optional[int]:
    """The pre-optimisation algorithm: one full hotp() per candidate step."""
    code = mfa._clean_code(code, digits)
    if code is None or not mfa._valid_numeric(code, digits):
        return None
    current = int(at // period)
    match = None
    for step in range(current - window, current + window + 1):
        if step < 0 or (last_used_step is not None and step <= last_used_step):
            continue
        raw = secret if isinstance(secret, bytes) else _ref_b32(mfa._normalize_secret(secret))
        if _ref_hotp(raw, step, digits, algorithm) == code:
            match = step
    return match


# ---------------------------------------------------------------------------
# base32 decoder
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "encoded, raw",
    [  # RFC 4648 section 10, padding stripped
        ("", b""),
        ("MY", b"f"),
        ("MZXQ", b"fo"),
        ("MZXW6", b"foo"),
        ("MZXW6YQ", b"foob"),
        ("MZXW6YTB", b"fooba"),
        ("MZXW6YTBOI", b"foobar"),
    ],
)
def test_b32decode_rfc4648_vectors(encoded: str, raw: bytes) -> None:
    assert mfa._b32decode(encoded) == raw


@pytest.mark.parametrize(
    "bad", ["A", "ABC", "ABCDEF", "ABCDEFGHA", "MZ=W6", "MZXW1", "MZXW8", "mzxw6", "MZXWé", "MZ XW"]
)
def test_b32decode_rejects_what_b32decode_rejects(bad: str) -> None:
    # lengths with remainder 1, 3 and 6, '=' in the middle, out-of-alphabet and non-ASCII
    assert _ref_b32(bad) is None
    with pytest.raises(ValueError):
        mfa._b32decode(bad)


def test_b32decode_fuzz_matches_stdlib() -> None:
    rng = random.Random(1234)
    alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    for _ in range(20_000):
        pool = alpha if rng.random() < 0.8 else alpha + "018=_ a-+é"
        s = mfa._normalize_secret("".join(rng.choice(pool) for _ in range(rng.randint(0, 40))))
        want = _ref_b32(s)
        try:
            got: Optional[bytes] = mfa._b32decode(s)
        except ValueError:
            got = None
        assert got == want, s


def test_b32decode_long_secret() -> None:
    raw = bytes(range(256)) * 50
    assert mfa._b32decode(base64.b32encode(raw).decode().rstrip("=")) == raw


def test_bad_secret_message_unchanged() -> None:
    with pytest.raises(ValueError, match="secret must be a base32 string"):
        hotp("not base32!!", 0)
    with pytest.raises(ValueError, match="secret must be a base32 string"):
        hotp("ÄÄÄÄÄÄÄÄÄÄÄÄÄÄÄÄ", 0)
    with pytest.raises(ValueError, match="at least 10 bytes"):
        hotp("", 0)


# ---------------------------------------------------------------------------
# Fast paths match the reference
# ---------------------------------------------------------------------------


def test_find_totp_step_matches_reference() -> None:
    rng = random.Random(99)
    for _ in range(3000):
        raw = bytes(rng.getrandbits(8) for _ in range(rng.choice([10, 20, 32])))
        sec: Any = base64.b32encode(raw).decode().rstrip("=") if rng.random() < 0.7 else raw
        alg = rng.choice(["sha1", "sha256", "sha512"])
        d = rng.choice([6, 7, 8])
        per = rng.choice([30, 60])
        at = rng.uniform(0, 4e9)
        cur = int(at // per)
        if rng.random() < 0.8:
            code: Any = _ref_hotp(raw, max(0, cur + rng.randint(-4, 4)), d, alg)
        else:
            code = rng.choice([123456, "12 34 56", "abc", None, 7, True])
        kw = dict(
            window=rng.randint(0, 3),
            period=per,
            digits=d,
            algorithm=alg,
            at=at,
            last_used_step=rng.choice([None, cur - 2, cur, cur + 1]),
        )
        assert find_totp_step(sec, code, **kw) == _ref_find_totp_step(sec, code, **kw)


def test_find_totp_step_all_skipped_does_not_decode_secret() -> None:
    # Unchanged behaviour: when last_used_step skips every step the secret isn't touched.
    assert find_totp_step("!!bad!!", "123456", at=900, last_used_step=10**9) is None


def test_verify_hotp_matches_reference() -> None:
    rng = random.Random(7)
    for _ in range(500):
        raw = bytes(rng.getrandbits(8) for _ in range(20))
        alg = rng.choice(["sha1", "sha256", "sha512"])
        d = rng.choice([6, 8])
        counter = rng.randint(0, 1000)
        look = rng.randint(0, 5)
        code = _ref_hotp(raw, counter + rng.randint(-1, 7), d, alg)
        want = None
        for c in range(counter, counter + look + 1):
            if _ref_hotp(raw, c, d, alg) == code and want is None:
                want = c + 1
        assert verify_hotp(raw, code, counter, look_ahead=look, digits=d, algorithm=alg) == want


def test_verify_hotp_errors_unchanged() -> None:
    with pytest.raises(ValueError, match="non-negative"):
        verify_hotp(RFC_SECRET, "755224", -1)
    with pytest.raises(ValueError, match="digits"):
        verify_hotp(RFC_SECRET, "1234567890", 0, digits=10)
    with pytest.raises(ValueError, match="algorithm"):
        verify_hotp(RFC_SECRET, "755224", 0, algorithm="md5")
    assert verify_hotp(RFC_SECRET, "abc", 0) is None


def test_steam_code_matches_reference() -> None:
    s = generate_totp_secret()
    raw = base64.b32decode(s + "=" * (-len(s) % 8))
    for at in (0, 29.9, 30, 1_700_000_000, 4e9):
        mac = hmac.new(raw, struct.pack(">Q", int(at // 30)), hashlib.sha1).digest()
        off = mac[-1] & 0x0F
        v = struct.unpack(">I", mac[off : off + 4])[0] & 0x7FFFFFFF
        want = ""
        for _ in range(5):
            v, r = divmod(v, 26)
            want += "23456789BCDFGHJKMNPQRTVWXY"[r]
        assert steam_code(s, at) == want


def test_uri_byte_identical_to_urlencode() -> None:
    def ref(kind: str, secret: str, account: str, issuer: Optional[str], params: dict) -> str:
        label = quote(account, safe="@")
        if issuer:
            label = f"{quote(issuer, safe='@')}:{label}"
        query: dict = {"secret": mfa._normalize_secret(secret)}
        if issuer:
            query["issuer"] = issuer
        query.update(params)
        return f"otpauth://{kind}/{label}?{urlencode(query, quote_via=quote)}"

    rng = random.Random(5)
    for _ in range(1000):
        sec = generate_totp_secret()
        acc = "".join(rng.choice(string.printable.replace(":", "") + "éü€") for _ in range(rng.randint(1, 20)))
        iss = rng.choice([None, "", "Acme Co", "Ünï/&=?"])
        per, dig, alg = rng.choice([30, 60]), rng.choice([6, 8]), rng.choice(["sha1", "SHA256"])
        img = rng.choice([None, "https://x/y.png?a=b&c"])
        params: dict = {}
        if alg.lower() != "sha1":
            params["algorithm"] = alg.upper()
        if dig != 6:
            params["digits"] = dig
        if per != 30:
            params["period"] = per
        if img:
            params["image"] = img
        assert totp_uri(sec, acc, iss, period=per, digits=dig, algorithm=alg, image=img) == ref(
            "totp", sec, acc, iss, params
        )
        hp: dict = {"counter": 5}
        if dig != 6:
            hp["digits"] = dig
        assert hotp_uri(sec, acc, iss, counter=5, digits=dig) == ref("hotp", sec, acc, iss, hp)


# ---------------------------------------------------------------------------
# S9: option bounds
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("w", [-1, MAX_TOTP_WINDOW + 1, 100_000, 1.5, True, "1", None])
def test_totp_window_out_of_range_raises(w: Any) -> None:
    with pytest.raises(ValueError, match="window"):
        verify_totp(RFC_SECRET, "123456", window=w)
    with pytest.raises(ValueError, match="window"):
        find_totp_step(RFC_SECRET, "garbage", window=w)  # config errors raise even for junk codes
    with pytest.raises(ValueError, match="window"):
        verify_steam_code(RFC_SECRET, "ABCDE", window=w)


def test_totp_window_bounds_inclusive() -> None:
    now = 1_700_000_000
    assert verify_totp(RFC_SECRET, totp(RFC_SECRET, at=now - 30 * MAX_TOTP_WINDOW), at=now, window=MAX_TOTP_WINDOW)
    assert verify_totp(RFC_SECRET, totp(RFC_SECRET, at=now), at=now, window=0)
    assert verify_steam_code(RFC_SECRET, steam_code(RFC_SECRET, now + 300), at=now, window=MAX_TOTP_WINDOW)


@pytest.mark.parametrize("n", [-1, MAX_HOTP_LOOK_AHEAD + 1, 10**6, 2.0, True])
def test_hotp_look_ahead_out_of_range_raises(n: Any) -> None:
    with pytest.raises(ValueError, match="look_ahead"):
        verify_hotp(RFC_SECRET, "755224", 0, look_ahead=n)


def test_hotp_look_ahead_max_ok() -> None:
    assert verify_hotp(RFC_SECRET, hotp(RFC_SECRET, 100), 0, look_ahead=MAX_HOTP_LOOK_AHEAD) == 101


# ---------------------------------------------------------------------------
# S9: Steam replay protection
# ---------------------------------------------------------------------------


def test_find_steam_step_and_replay() -> None:
    s = generate_totp_secret()
    now = 1_700_000_015.0
    step = int(now // 30)
    code = steam_code(s, now)
    assert find_steam_step(s, code, at=now) == step
    assert find_steam_step(s, code.lower(), at=now) == step
    assert verify_steam_code(s, code, at=now, last_used_step=step - 1)
    # replay of the same code is refused once its step is stored
    assert find_steam_step(s, code, at=now, last_used_step=step) is None
    assert not verify_steam_code(s, code, at=now, last_used_step=step)
    # a code from the next step still works after storing this one
    nxt = steam_code(s, now + 30)
    assert find_steam_step(s, nxt, at=now, last_used_step=step) == step + 1


def test_steam_near_epoch_skips_negative_steps() -> None:
    s = generate_totp_secret()
    # steps -2 and -1 are skipped (they used to raise struct.error)
    assert find_steam_step(s, steam_code(s, 5), at=5, window=2) == 0
    assert find_steam_step(s, steam_code(s, 35), at=5, window=2) == 1


def test_steam_bad_code_types() -> None:
    for bad in (None, 12345, "ABCD", "ABCDEF", b"ABCDE"):
        assert find_steam_step(RFC_SECRET, bad, at=time.time()) is None
