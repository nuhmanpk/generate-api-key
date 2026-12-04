"""Multi-factor authentication helpers. Standard library only.

* TOTP / HOTP (RFC 6238 / RFC 4226): authenticator-app codes.
* Recovery codes: single-use backup codes, stored hashed.
* One-time codes: short numeric codes for email/SMS with expiry.
* AttemptLimiter: in-memory brute-force guard for code checks.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import math
import secrets
import struct
import threading
import time
from collections import OrderedDict
from collections.abc import Iterable
from typing import TYPE_CHECKING, Any, Optional, Union
from urllib.parse import quote

if TYPE_CHECKING:
    from . import ApiKey

from .utils import add_dashes, build_charset, hash_code, random_key, safe_equals, verify_code

__all__ = [
    "AttemptLimiter",
    "find_steam_step",
    "find_totp_step",
    "generate_otp",
    "generate_recovery_codes",
    "generate_totp_secret",
    "google_migration_uri",
    "hash_otp",
    "hash_recovery_code",
    "hotp",
    "hotp_uri",
    "normalize_recovery_code",
    "steam_code",
    "totp",
    "totp_now",
    "totp_uri",
    "verify_hotp",
    "verify_otp",
    "verify_recovery_code",
    "verify_steam_code",
    "verify_totp",
]

_ALGORITHMS = {"sha1": hashlib.sha1, "sha256": hashlib.sha256, "sha512": hashlib.sha512}


# ---------------------------------------------------------------------------
# HOTP / TOTP
# ---------------------------------------------------------------------------


def generate_totp_secret(num_bytes: int = 20) -> str:
    """Return a new random base32 secret (no padding) for an authenticator app.

    20 bytes (160 bits) is the RFC 4226 recommendation and the common default.
    """
    if num_bytes < 10:
        raise ValueError("num_bytes must be at least 10 (80 bits).")
    return base64.b32encode(secrets.token_bytes(num_bytes)).decode().rstrip("=")


# RFC 4226 asks for >= 128 bits (160 recommended, our default); 80 is accepted
# so secrets from older issuers still verify. Anything shorter is rejected.
_MIN_SECRET_BYTES = 10


def _normalize_secret(secret: str) -> str:
    return secret.replace(" ", "").replace("-", "").upper().rstrip("=")


_B32 = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
_B32_TO_INT32 = bytes.maketrans(_B32, b"0123456789ABCDEFGHIJKLMNOPQRSTUV")  # int(x, 32) digits
_B32_TAIL_OK = frozenset((0, 2, 4, 5, 7))  # unpadded lengths mod 8 that b32decode accepts


def _b32decode(s: str) -> bytes:
    """``base64.b32decode(s + padding)`` for an upper-case unpadded string, ~5x faster.

    Same bytes and the same accepted/rejected inputs (fuzz-tested); raises ValueError.
    """
    b = s.encode("ascii")  # UnicodeEncodeError is a ValueError
    n = len(b)
    if n % 8 not in _B32_TAIL_OK or b.translate(None, _B32):
        raise ValueError("invalid base32")
    nbytes = n * 5 // 8
    if not nbytes:
        return b""
    return (int(b.translate(_B32_TO_INT32), 32) >> (n * 5 - nbytes * 8)).to_bytes(nbytes, "big")


def _decode_secret(secret: Union[str, bytes]) -> bytes:
    if isinstance(secret, bytes):
        raw = secret
    elif isinstance(secret, str):
        try:
            raw = _b32decode(_normalize_secret(secret))
        except ValueError as e:
            raise ValueError("secret must be a base32 string.") from e
    else:
        raise TypeError("secret must be a base32 str or bytes.")
    if len(raw) < _MIN_SECRET_BYTES:
        raise ValueError(f"secret must be at least {_MIN_SECRET_BYTES} bytes (80 bits).")
    return raw


def _check(digits: int, algorithm: str) -> Any:
    # RFC 4226 truncation yields 31 bits, so 9+ digits add no real strength.
    if not 6 <= digits <= 8:
        raise ValueError("digits must be between 6 and 8.")
    try:
        return _ALGORITHMS[algorithm.lower()]
    except KeyError:
        raise ValueError(f"algorithm must be one of {sorted(_ALGORITHMS)}.") from None


def _clean_code(code: object, digits: Optional[int] = None) -> Optional[str]:
    """Normalize user input to an ASCII string, or None if it can't be a code.

    Ints (e.g. from JSON) are zero-padded when ``digits`` is known, since
    ``str(4411)`` would silently drop the leading zeros of ``004411``.
    """
    if isinstance(code, bool):
        return None
    if isinstance(code, int):
        if code < 0 or digits is None:
            return None
        return str(code).zfill(digits)
    if not isinstance(code, str) or len(code) > 64:
        return None
    code = code.replace(" ", "").replace("-", "")
    return code if code.isascii() else None


def _valid_numeric(code: str, digits: int) -> bool:
    return len(code) == digits and code.isdigit()


# Each extra step/counter accepted is another chance for a guessed code to pass
# ((2w+1) / 10**digits per guess) and another HMAC per call, so cap them.
MAX_TOTP_WINDOW = 10
MAX_HOTP_LOOK_AHEAD = 100


def _check_range(name: str, value: object, high: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= high:
        raise ValueError(f"{name} must be an integer between 0 and {high}.")


def hotp(secret: Union[str, bytes], counter: int, *, digits: int = 6, algorithm: str = "sha1") -> str:
    """Return the HOTP code for ``counter`` (RFC 4226)."""
    digest = _check(digits, algorithm)
    if counter < 0:
        raise ValueError("counter must be non-negative.")
    return _hotp_code(hmac.new(_decode_secret(secret), _BE64(counter), digest).digest(), digits)


_BE64 = struct.Struct(">Q").pack
_BE32_AT = struct.Struct(">I").unpack_from


def _hotp_code(mac: bytes, digits: int) -> str:
    return str((_BE32_AT(mac, mac[-1] & 0x0F)[0] & 0x7FFFFFFF) % 10**digits).zfill(digits)


def totp(
    secret: Union[str, bytes],
    at: Optional[float] = None,
    *,
    period: int = 30,
    digits: int = 6,
    algorithm: str = "sha1",
) -> str:
    """Return the TOTP code at unix time ``at`` (default: now). RFC 6238."""
    if period < 1:
        raise ValueError("period must be positive.")
    t = time.time() if at is None else at
    return hotp(secret, int(t // period), digits=digits, algorithm=algorithm)


def totp_now(secret: Union[str, bytes], **options: Any) -> str:
    """Current TOTP code. Same options as :func:`totp`."""
    return totp(secret, **options)


def find_totp_step(
    secret: Union[str, bytes],
    code: object,
    *,
    window: int = 1,
    period: int = 30,
    digits: int = 6,
    algorithm: str = "sha1",
    at: Optional[float] = None,
    last_used_step: Optional[int] = None,
) -> Optional[int]:
    """Return the time step ``code`` matches, or None.

    ``window`` steps either side are accepted to tolerate clock drift. Store
    the returned step and pass it back as ``last_used_step`` so the same code
    can't be replayed.
    ``window`` must be 0..10 (:data:`MAX_TOTP_WINDOW`); larger values raise ValueError.
    """
    _check_range("window", window, MAX_TOTP_WINDOW)
    code = _clean_code(code, digits)
    if code is None or not _valid_numeric(code, digits):
        return None
    if period < 1:
        raise ValueError("period must be positive.")
    t = time.time() if at is None else at
    current = int(t // period)
    match = None
    base = None
    for step in range(current - window, current + window + 1):
        if step < 0 or (last_used_step is not None and step <= last_used_step):
            continue
        if base is None:  # decode the secret once, keyed HMAC state reused per step
            base = hmac.new(_decode_secret(secret), digestmod=_check(digits, algorithm))
        h = base.copy()
        h.update(_BE64(step))
        # check all candidates; no early exit
        if safe_equals(_hotp_code(h.digest(), digits), code):
            match = step
    return match


def verify_totp(secret: Union[str, bytes], code: object, **options: Any) -> bool:
    """True if ``code`` is valid now. Options as :func:`find_totp_step`."""
    return find_totp_step(secret, code, **options) is not None


_STEAM_ALPHABET = "23456789BCDFGHJKMNPQRTVWXY"


def _steam_from_mac(mac: bytes) -> str:
    value = _BE32_AT(mac, mac[-1] & 0x0F)[0] & 0x7FFFFFFF
    out = []
    for _ in range(5):
        value, rem = divmod(value, 26)
        out.append(_STEAM_ALPHABET[rem])
    return "".join(out)


def steam_code(secret: Union[str, bytes], at: Optional[float] = None) -> str:
    """Steam Guard style 5-character code (HMAC-SHA1, 30 s steps, Steam's alphabet)."""
    t = time.time() if at is None else at
    return _steam_from_mac(hmac.new(_decode_secret(secret), _BE64(int(t // 30)), hashlib.sha1).digest())


def find_steam_step(
    secret: Union[str, bytes],
    code: object,
    *,
    window: int = 1,
    at: Optional[float] = None,
    last_used_step: Optional[int] = None,
) -> Optional[int]:
    """Return the 30 s time step a Steam Guard style ``code`` matches, or None.

    Case-insensitive, checks every candidate (no early exit). ``window`` must be
    0..10. Store the returned step and pass it back as ``last_used_step`` so the
    same code can't be replayed.
    """
    _check_range("window", window, MAX_TOTP_WINDOW)
    if not isinstance(code, str) or len(code) != 5:
        return None
    code = code.upper()
    t = time.time() if at is None else at
    match = None
    base = None
    for k in range(-window, window + 1):
        step = int((t + k * 30) // 30)  # same step as steam_code(secret, t + k * 30)
        if step < 0 or (last_used_step is not None and step <= last_used_step):
            continue
        if base is None:  # decode the secret once, keyed HMAC state reused per step
            base = hmac.new(_decode_secret(secret), digestmod=hashlib.sha1)
        h = base.copy()
        h.update(_BE64(step))
        if safe_equals(_steam_from_mac(h.digest()), code):
            match = step
    return match


def verify_steam_code(
    secret: Union[str, bytes],
    code: object,
    *,
    window: int = 1,
    at: Optional[float] = None,
    last_used_step: Optional[int] = None,
) -> bool:
    """True if a Steam Guard style ``code`` is valid now (case-insensitive, no early exit).

    Options as :func:`find_steam_step`; use that to get the step for replay protection.
    """
    return find_steam_step(secret, code, window=window, at=at, last_used_step=last_used_step) is not None


def _varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def _field_bytes(num: int, data: bytes) -> bytes:
    return _varint(num << 3 | 2) + _varint(len(data)) + data


def _field_int(num: int, value: int) -> bytes:
    return _varint(num << 3) + _varint(value)


def google_migration_uri(accounts: Iterable[dict[str, Any]]) -> str:
    """``otpauth-migration://`` URI that Google Authenticator can import (as a QR code).

    ``accounts``: dicts with ``secret`` (base32), ``name`` and optional
    ``issuer``, ``digits`` (6 or 8), ``algorithm`` (sha1/sha256/sha512). All are TOTP.
    Keep the URI private: it contains the secrets. Large batches should be split
    into several URIs, since one QR code holds only so much.
    """
    algs = {"sha1": 1, "sha256": 2, "sha512": 3}
    params = b""
    for acc in accounts:
        digits = int(acc.get("digits", 6))
        alg = str(acc.get("algorithm", "sha1")).lower()
        if digits not in (6, 8) or alg not in algs:
            raise ValueError("digits must be 6 or 8; algorithm must be sha1, sha256 or sha512.")
        item = (
            _field_bytes(1, _decode_secret(acc["secret"]))
            + _field_bytes(2, str(acc["name"]).encode())
            + _field_bytes(3, str(acc.get("issuer", "")).encode())
            + _field_int(4, algs[alg])
            + _field_int(5, 1 if digits == 6 else 2)
            + _field_int(6, 2)
        )
        params += _field_bytes(1, item)
    if not params:
        raise ValueError("accounts must not be empty.")
    payload = params + _field_int(2, 1) + _field_int(3, 1) + _field_int(4, 0) + _field_int(5, secrets.randbits(31))
    return "otpauth-migration://offline?data=" + quote(base64.b64encode(payload).decode(), safe="")


def verify_hotp(
    secret: Union[str, bytes],
    code: object,
    counter: int,
    *,
    look_ahead: int = 0,
    digits: int = 6,
    algorithm: str = "sha1",
) -> Optional[int]:
    """Check an HOTP ``code`` against ``counter`` .. ``counter + look_ahead``.

    Returns the **next counter** to store (always >= 1, so truthy) or None.
    ``look_ahead`` must be 0..100 (:data:`MAX_HOTP_LOOK_AHEAD`); larger values raise ValueError.
    """
    _check_range("look_ahead", look_ahead, MAX_HOTP_LOOK_AHEAD)
    code = _clean_code(code, digits)
    if code is None or not _valid_numeric(code, digits):
        return None
    digest = _check(digits, algorithm)
    if counter < 0:
        raise ValueError("counter must be non-negative.")
    base = hmac.new(_decode_secret(secret), digestmod=digest)  # decoded once, state reused
    match = None
    for c in range(counter, counter + look_ahead + 1):
        h = base.copy()
        h.update(_BE64(c))
        # check all candidates; no early exit
        if safe_equals(_hotp_code(h.digest(), digits), code) and match is None:
            match = c + 1
    return match


def _otpauth_uri(kind: str, secret: str, account: str, issuer: Optional[str], params: dict[str, Any]) -> str:
    if not account:
        raise ValueError("account is required (e.g. the user's email).")
    # ':' separates issuer and account in the label; inside either it is ambiguous.
    if ":" in account or (issuer and ":" in issuer):
        raise ValueError("account and issuer must not contain ':'.")
    _decode_secret(secret)  # validate
    label = quote(account, safe="@")
    if issuer:
        label = f"{quote(issuer, safe='@')}:{label}"
    # Same bytes as urlencode(query, quote_via=quote): values are quoted with safe="", keys are
    # written as-is, so any new param key must be URL-safe ([a-z] today).
    query = ["secret=" + quote(_normalize_secret(secret), safe="")]
    if issuer:
        query.append("issuer=" + quote(issuer, safe=""))
    query.extend(f"{k}={quote(str(v), safe='')}" for k, v in params.items())
    return f"otpauth://{kind}/{label}?{'&'.join(query)}"


def totp_uri(
    secret: str,
    account: str,
    issuer: Optional[str] = None,
    *,
    period: int = 30,
    digits: int = 6,
    algorithm: str = "sha1",
    image: Optional[str] = None,
) -> str:
    """``otpauth://totp/...`` URI to show as a QR code in your MFA setup screen.

    Non-default ``period``/``digits``/``algorithm`` are included; note that
    some apps (e.g. Google Authenticator) ignore them.
    """
    _check(digits, algorithm)
    if period < 1:
        raise ValueError("period must be positive.")
    params: dict[str, Any] = {}
    if algorithm.lower() != "sha1":
        params["algorithm"] = algorithm.upper()
    if digits != 6:
        params["digits"] = digits
    if period != 30:
        params["period"] = period
    if image:
        params["image"] = image
    return _otpauth_uri("totp", secret, account, issuer, params)


def hotp_uri(
    secret: str,
    account: str,
    issuer: Optional[str] = None,
    *,
    counter: int = 0,
    digits: int = 6,
    algorithm: str = "sha1",
) -> str:
    """``otpauth://hotp/...`` URI for counter-based tokens."""
    _check(digits, algorithm)
    params: dict[str, Any] = {"counter": counter}
    if algorithm.lower() != "sha1":
        params["algorithm"] = algorithm.upper()
    if digits != 6:
        params["digits"] = digits
    return _otpauth_uri("hotp", secret, account, issuer, params)


# ---------------------------------------------------------------------------
# Recovery codes
# ---------------------------------------------------------------------------

# Crockford base32: no I, L, O, U. Easy to read aloud and type.
_RECOVERY_CHARS = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_RECOVERY_FIX = str.maketrans({"O": "0", "I": "1", "L": "1"})


def generate_recovery_codes(count: int = 10, length: int = 10, group: int = 5) -> list[str]:
    """Return ``count`` single-use backup codes like ``7KQ2M-9XPAB``.

    Show them to the user once and store only :func:`hash_recovery_code` of each.
    Default: 10 chars of Crockford base32 = 50 bits each.
    """
    if count < 1 or length < 8:
        raise ValueError("count must be >= 1 and length >= 8 (40 bits).")
    codes: set[str] = set()
    while len(codes) < count:
        codes.add(random_key(length, _RECOVERY_CHARS))
    return [add_dashes(c, group) if group else c for c in codes]


def normalize_recovery_code(code: str) -> str:
    """Upper-case, drop spaces/dashes, map look-alikes (O->0, I/L->1)."""
    cleaned = _clean_code(code)
    if cleaned is None:
        raise ValueError("recovery code must be an ASCII string.")
    return cleaned.upper().translate(_RECOVERY_FIX)


def hash_recovery_code(code: str, pepper: Optional[str] = None) -> str:
    """Hash a recovery code for storage (normalized, salted PBKDF2).

    Each call gives a different string (random salt), so verify with
    :func:`verify_recovery_code`, never by comparing hashes.
    """
    return hash_code(normalize_recovery_code(code), pepper)


def verify_recovery_code(code: str, hashes: Iterable[str], pepper: Optional[str] = None) -> Optional[str]:
    """Return the stored hash that ``code`` matches, or None.

    Delete the returned hash afterwards so the code can't be reused.
    """
    cleaned = _clean_code(code)
    if cleaned is None:
        return None
    normalized = cleaned.upper().translate(_RECOVERY_FIX)
    match = None
    for h in hashes:  # check every hash; no early exit
        if verify_code(normalized, h, pepper) and match is None:
            match = h
    return match


# ---------------------------------------------------------------------------
# Email / SMS one-time codes
# ---------------------------------------------------------------------------


def generate_otp(digits: int = 6, expiry: Optional[float] = 10, *, charset: str = "0123456789") -> ApiKey:
    """Return a one-time code (an :class:`~generateapikey.ApiKey`) for email/SMS.

    ``expiry`` is in minutes (default 10); ``None`` for no expiry. Short codes
    are only safe with an attempt limit, see :class:`AttemptLimiter`.
    """
    from . import ApiKey  # avoid import cycle

    if not 4 <= digits <= 12:
        raise ValueError("digits must be between 4 and 12.")
    if expiry is not None and (not math.isfinite(expiry) or expiry <= 0):
        raise ValueError("expiry must be a positive, finite number of minutes.")
    code = random_key(digits, build_charset(charset))
    expires_at = None if expiry is None else int(time.time() + expiry * 60)
    return ApiKey(code, expires_at)


def hash_otp(code: str, pepper: Optional[str] = None) -> str:
    """Hash a one-time code for storage (salted PBKDF2).

    A 6-digit code has only 10**6 values, so anyone who can read the stored
    hash *and* knows the pepper can brute-force it. Use a ``pepper`` kept
    outside the database, and keep the expiry short.
    """
    cleaned = _clean_code(code)
    if cleaned is None:
        raise ValueError("code must be an ASCII string.")
    return hash_code(cleaned, pepper)


def verify_otp(
    code: object,
    hashed: str,
    expires_at: Optional[float] = None,
    *,
    pepper: Optional[str] = None,
) -> bool:
    """True if ``code`` matches ``hashed`` and ``expires_at`` hasn't passed."""
    if expires_at is not None and time.time() >= expires_at:
        return False
    cleaned = _clean_code(code)
    if cleaned is None:
        return False
    return verify_code(cleaned, hashed, pepper)


# ---------------------------------------------------------------------------
# Attempt limiting
# ---------------------------------------------------------------------------


class AttemptLimiter:
    """Thread-safe, in-memory attempt limiter.

    Use :meth:`hit` (atomic check-and-count) **before** verifying::

        limiter = AttemptLimiter(max_attempts=5, window=15 * 60)

        if not limiter.hit(user_id):
            return "Too many attempts"
        if verify_totp(secret, code):
            limiter.reset(user_id)

    ``hit`` counts the attempt before the (slow) verification runs, so parallel
    requests can't all slip past the limit.

    Memory is bounded by ``max_keys``: expired entries are dropped first, then
    the oldest ones. Single-process only; with several workers keep the
    counter in Redis or your database instead.
    """

    def __init__(self, max_attempts: int = 5, window: float = 900, max_keys: int = 100_000):
        if max_attempts < 1 or window <= 0 or max_keys < 1:
            raise ValueError("max_attempts, window and max_keys must be positive.")
        self.max_attempts = max_attempts
        self.window = window
        self.max_keys = max_keys
        self._lock = threading.Lock()
        # key -> (count, window_start); insertion order == window_start order
        self._entries: OrderedDict[str, tuple[int, float]] = OrderedDict()

    def _purge(self, now: float) -> None:
        """Drop expired entries from the front. Amortized O(1)."""
        entries = self._entries
        while entries:
            _, (_, start) = next(iter(entries.items()))
            if now - start < self.window:
                break
            entries.popitem(last=False)

    def _count(self, key: str, now: float) -> int:
        entry = self._entries.get(key)
        if entry is None:
            return 0
        if now - entry[1] >= self.window:
            del self._entries[key]
            return 0
        return entry[0]

    def _add(self, key: str, now: float) -> int:
        count = self._count(key, now)
        if count:
            self._entries[key] = (count + 1, self._entries[key][1])
        else:
            self._entries[key] = (1, now)
            while len(self._entries) > self.max_keys:
                self._entries.popitem(last=False)
        return count + 1

    def hit(self, key: str) -> bool:
        """Atomically record an attempt. Returns False if the key is over the limit."""
        with self._lock:
            now = time.monotonic()
            self._purge(now)
            if self._count(key, now) >= self.max_attempts:
                return False
            self._add(key, now)
            return True

    def fail(self, key: str) -> int:
        """Record a failed attempt. Returns the number of attempts left."""
        with self._lock:
            now = time.monotonic()
            self._purge(now)
            return max(0, self.max_attempts - self._add(key, now))

    def is_blocked(self, key: str) -> bool:
        with self._lock:
            return self._count(key, time.monotonic()) >= self.max_attempts

    def remaining(self, key: str) -> int:
        with self._lock:
            return max(0, self.max_attempts - self._count(key, time.monotonic()))

    def reset(self, key: str) -> None:
        with self._lock:
            self._entries.pop(key, None)
