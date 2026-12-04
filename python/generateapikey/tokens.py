"""Signed, self-expiring tokens for magic links, email verification and password resets.

Format: ``<base64url(json payload)>.<base64url(HMAC-SHA256)>``. The payload is
readable (not encrypted), so don't put secrets in it.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import re
import secrets
import time
from typing import Any, Optional, Union

from .utils import safe_equals, subkey

__all__ = ["decode_jwt", "decode_jwt_jwks", "encode_jwt", "generate_signed_token", "verify_signed_token"]


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _b64d(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


_B64URL = re.compile(r"[A-Za-z0-9_-]*")
_B64URL_VALUE = {c: i for i, c in enumerate("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")}


def _b64d_strict(data: str) -> Optional[bytes]:
    """Canonical, unpadded base64url (RFC 7515 §2) or None.

    Rejects padding, characters outside the URL-safe alphabet, impossible
    lengths and non-zero trailing bits, so every byte string has exactly one
    accepted encoding (a token can't be re-spelled to dodge a denylist).
    """
    rem = len(data) % 4
    if rem == 1 or not _B64URL.fullmatch(data):
        return None
    if rem and _B64URL_VALUE[data[-1]] & (0x0F if rem == 2 else 0x03):
        return None
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def _reject_constant(name: str) -> Any:
    raise ValueError(f"{name} is not valid JSON")


_DECODER = json.JSONDecoder(parse_constant=_reject_constant)


def _loads(raw: bytes) -> Any:
    """``json.loads(raw)`` that refuses NaN/Infinity (not JSON per RFC 8259)."""
    text = raw.decode("utf-8", "surrogatepass")  # RFC 7515/7519: UTF-8 only, never UTF-16/32
    if text.startswith("\ufeff"):  # one UTF-8 BOM is dropped, as JS TextDecoder does
        text = text[1:]
    return _DECODER.decode(text)


# Pre-built encoders: json.dumps(..., separators=...) builds a new JSONEncoder per call.
# allow_nan=False: NaN/Infinity aren't JSON, and other implementations can't read them.
_dumps_compact = json.JSONEncoder(separators=(",", ":"), allow_nan=False).encode
_dumps_sorted = json.JSONEncoder(separators=(",", ":"), sort_keys=True, allow_nan=False).encode


def _finite(v: Any) -> bool:
    """A JSON number usable as a time: int or finite float, not bool.

    An int too large for a float (``1e400`` written out in digits) is not finite:
    JavaScript parses it to Infinity, so both ports reject it.
    """
    if isinstance(v, bool):
        return False
    if isinstance(v, int):
        try:
            float(v)
        except OverflowError:
            return False
        return True
    return isinstance(v, float) and math.isfinite(v)


MIN_SECRET_LENGTH = 16
_MAX_TOKEN_LENGTH = 8192
#: JWTs may be larger: an ML-DSA-87 signature alone is ~6.2 KB of base64url.
_MAX_JWT_LENGTH = 16384
#: A public key is not a secret: using one as an HMAC key is the classic algorithm-confusion mistake.
_PUBLIC_KEY_PREFIXES = ("-----BEGIN", "ssh-rsa", "ssh-ed25519", "ecdsa-sha2-", '{"kty"')


def _check_secret(secret: str) -> None:
    if not isinstance(secret, str) or len(secret) < MIN_SECRET_LENGTH:
        raise ValueError(
            f"secret must be a string of at least {MIN_SECRET_LENGTH} characters; "
            "a short secret can be brute-forced from any token."
        )
    if secret.lstrip().startswith(_PUBLIC_KEY_PREFIXES):
        raise ValueError(
            "secret looks like a PEM, SSH or JWK key; HMAC needs a random shared secret. "
            "For RS/PS/ES/EdDSA/ML-DSA pass the matching algorithm instead."
        )


def _sign(secret: str, body: str, context: Optional[str] = None) -> str:
    # Per-purpose subkey: reusing one secret as a hash pepper can't forge tokens.
    msg = body.encode()
    if context is not None:
        # Bound tokens sign an extra, never-transmitted value (session id, device id...).
        msg += b"\x1f" + hashlib.sha256(context.encode("utf-8", "surrogatepass")).digest()
    return _b64e(hmac.digest(subkey(secret, "token"), msg, "sha256"))


def generate_signed_token(
    secret: str,
    data: Optional[dict[str, Any]] = None,
    *,
    purpose: str = "default",
    expiry: Optional[float] = 15,
    context: Optional[str] = None,
) -> str:
    """Return a URL-safe signed token.

    Args:
        secret: Server secret, at least 16 characters (keep it out of the database).
        data: JSON-serialisable dict, e.g. ``{"uid": 42}``. NaN and Infinity
            are refused (``ValueError``): they aren't JSON.
        purpose: Binds the token to one use (``"login"``, ``"reset"``...), so
            a token made for one flow is rejected by another.
        expiry: Lifetime in minutes (default 15). ``None`` = never expires.
        context: Optional value the token is *bound* to, such as the session
            id or a device cookie. It is signed but not stored in the token, so
            a leaked link only works where the same ``context`` is presented at
            verification. Don't bind to IP addresses; mobile IPs change.

    Each token carries a random ``jti`` id; store used ids if a token must
    work only once.
    """
    _check_secret(secret)
    if not isinstance(purpose, str):
        raise TypeError("purpose must be a string.")
    if expiry is not None and (not math.isfinite(expiry) or expiry <= 0):
        raise ValueError("expiry must be a positive, finite number of minutes.")
    payload: dict[str, Any] = {"p": purpose, "jti": secrets.token_urlsafe(12), "d": data or {}}
    if expiry is not None:
        payload["exp"] = int(time.time() + expiry * 60)
    body = _b64e(_dumps_sorted(payload).encode())
    if context is not None and not isinstance(context, str):
        raise TypeError("context must be a string.")
    return f"{body}.{_sign(secret, body, context)}"


def verify_signed_token(
    token: str,
    secret: str,
    *,
    purpose: str = "default",
    with_meta: bool = False,
    context: Optional[str] = None,
) -> Optional[dict[str, Any]]:
    """Return the token's ``data`` if the signature, purpose and expiry check out, else None.

    With ``with_meta=True`` returns ``{"data", "jti", "exp"}`` instead.
    ``context`` must equal the value the token was generated with (if any).
    """
    _check_secret(secret)
    if not isinstance(token, str) or len(token) > _MAX_TOKEN_LENGTH or not token.isascii() or token.count(".") != 1:
        return None
    body, sig = token.split(".")
    if context is not None and not isinstance(context, str):
        return None
    if not safe_equals(_sign(secret, body, context), sig):
        return None
    try:
        payload = _loads(_b64d(body))
    except (ValueError, RecursionError):  # UnicodeDecodeError is a ValueError
        return None
    if not isinstance(payload, dict) or not safe_equals(str(payload.get("p", "")), purpose):
        return None
    exp = payload.get("exp")
    if exp is not None and (not _finite(exp) or time.time() >= exp):
        return None
    if with_meta:
        return {"data": payload.get("d", {}), "jti": payload.get("jti"), "exp": exp}
    data: dict[str, Any] = payload.get("d", {})
    return data


_ASYM = (
    *("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"),
    *("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"),
)
_JWT_ALGS: dict[str, str] = {"HS256": "sha256", "HS384": "sha384", "HS512": "sha512"}
_KNOWN_ALGS = frozenset((*_JWT_ALGS, *_ASYM))
# b64url of the default header per algorithm: skips json+base64 on encode, and json on decode.
_DEFAULT_HEADER = {a: _b64e(_dumps_compact({"alg": a, "typ": "JWT"}).encode()) for a in sorted(_KNOWN_ALGS)}
_DEFAULT_HEADER_ALG = {v: k for k, v in _DEFAULT_HEADER.items()}


def _jwt_sig(secret: str, signing_input: bytes, algorithm: str) -> bytes:
    return hmac.digest(secret.encode("utf-8"), signing_input, _JWT_ALGS[algorithm])


def encode_jwt(
    claims: dict[str, Any],
    secret: Union[str, bytes],
    *,
    algorithm: str = "HS256",
    expiry: Optional[float] = 15,
    issuer: Optional[str] = None,
    audience: Optional[str] = None,
    headers: Optional[dict[str, Any]] = None,
) -> str:
    """Return a standard HMAC-signed JWT (RFC 7519), readable by any JWT library.

    ``expiry`` is minutes (``None`` = no ``exp``). ``iat``, ``exp``, ``iss`` and
    ``aud`` are added to ``claims`` unless already set.

    ``algorithm`` is HS256/384/512 (``secret`` is a shared secret of 16+ chars)
    or RS/PS/ES 256/384/512 or EdDSA (``secret`` is a PEM private key; needs
    ``pip install "generateapikey[crypto]"``), or the post-quantum ML-DSA-44/65/87
    (FIPS 204, RFC 9964; needs ``cryptography>=48``). ``alg: none`` can neither be
    created nor accepted.

    Raises ``ValueError`` for a PEM/SSH/JWK key used as an HS* secret, a
    ``crit`` entry in ``headers`` (no JWS extensions are implemented, so
    verifiers here reject it), and NaN or Infinity anywhere in the claims.
    """
    asym = algorithm in _ASYM
    if not asym:
        _check_secret(secret)  # type: ignore[arg-type]
    if algorithm not in _JWT_ALGS and not asym:
        raise ValueError(f"algorithm must be one of {sorted(_KNOWN_ALGS)}.")
    if expiry is not None and (not math.isfinite(expiry) or expiry <= 0):
        raise ValueError("expiry must be a positive, finite number of minutes.")
    now = int(time.time())
    payload = dict(claims)
    payload.setdefault("iat", now)
    if expiry is not None:
        payload.setdefault("exp", int(now + expiry * 60))
    if issuer is not None:
        payload.setdefault("iss", issuer)
    if audience is not None:
        payload.setdefault("aud", audience)
    if headers:
        if "crit" in headers:
            raise ValueError("crit headers aren't supported: decode_jwt rejects tokens that carry one.")
        typ = headers.get("typ")
        head = _b64e(
            _dumps_compact({**headers, "alg": algorithm, "typ": typ if isinstance(typ, str) else "JWT"}).encode()
        )
    else:
        head = _DEFAULT_HEADER[algorithm]
    signing_input = f"{head}.{_b64e(_dumps_compact(payload).encode())}"
    if asym:
        from . import _jwt_asym

        sig = _jwt_asym.sign(algorithm, secret, signing_input.encode())
    else:
        sig = _jwt_sig(secret, signing_input.encode(), algorithm)  # type: ignore[arg-type]
    return f"{signing_input}.{_b64e(sig)}"


def _check_options(leeway: Any, audience: Any, verify_aud: Any, typ: Any) -> float:
    """Validate decode options (programmer errors raise); returns ``leeway`` as a float."""
    try:
        seconds = float(leeway) if _finite(leeway) else math.nan
    except OverflowError:
        seconds = math.nan
    if not math.isfinite(seconds) or seconds < 0:  # NaN/inf leeway would accept any expired token
        raise ValueError("leeway must be a finite, non-negative number of seconds.")
    if audience is not None and not verify_aud:
        raise ValueError("Pass either audience or verify_aud=False, not both.")
    if typ is not None and (not isinstance(typ, str) or not typ):
        raise ValueError("typ must be a non-empty string.")
    return seconds


def _norm_typ(value: str) -> str:
    """RFC 7515 §4.1.9: compare media types case-insensitively, ``application/`` prefix optional."""
    value = value.lower()
    return value[12:] if value.startswith("application/") else value


def _parse_header(head: str) -> Optional[dict[str, Any]]:
    """The JOSE header as a dict, or None if it's malformed or names a ``crit`` extension."""
    alg = _DEFAULT_HEADER_ALG.get(head)
    if alg is not None:  # exactly the header we produce: skip base64 + JSON
        return {"alg": alg, "typ": "JWT"}
    raw = _b64d_strict(head)
    if raw is None:
        return None
    try:
        header = _loads(raw)
    except (ValueError, RecursionError):  # UnicodeDecodeError is a ValueError
        return None
    # RFC 7515 §4.1.11: an unknown crit extension MUST be rejected; we implement none.
    if not isinstance(header, dict) or "crit" in header:
        return None
    return header


def decode_jwt(
    token: str,
    secret: Union[str, bytes],
    *,
    algorithms: tuple[str, ...] = ("HS256",),
    issuer: Optional[str] = None,
    audience: Optional[str] = None,
    leeway: float = 0,
    require_exp: bool = True,
    verify_aud: bool = True,
    typ: Optional[str] = None,
) -> Optional[dict[str, Any]]:
    """Return the claims if the JWT is valid, else None (never raises on bad tokens).

    The accepted ``algorithms`` are pinned by you, never taken from the token
    header, which blocks algorithm-confusion attacks. Checks signature, ``exp``,
    ``nbf``, ``iat`` (a number if present), and ``iss``/``aud`` when you pass them.
    ``require_exp`` rejects tokens without an ``exp``.

    A token carrying an ``aud`` claim is rejected unless you pass ``audience``
    (RFC 7519 §4.1.3); ``verify_aud=False`` turns audience checking off.
    ``typ`` (e.g. ``"at+jwt"``) requires that header ``typ``, compared
    case-insensitively with an optional ``application/`` prefix (RFC 8725 §3.11).
    ``leeway`` is seconds of clock skew allowed for ``exp``/``nbf`` (finite, >= 0).
    Tokens whose header carries ``crit`` are rejected (no extensions are supported).

    For RS/PS/ES/EdDSA/ML-DSA algorithms pass the PEM public key as ``secret``. HS and RS/ES
    algorithms can't be mixed in one call: that is the classic algorithm-confusion
    attack (an HMAC token "signed" with your public key). A key of the wrong type
    raises ``ValueError`` when one algorithm is pinned; with several, a token whose
    header picks an algorithm the key doesn't fit is just invalid (None).
    """
    if isinstance(algorithms, str) or not algorithms or not all(a in _KNOWN_ALGS for a in algorithms):
        raise ValueError(f"algorithms must be a tuple drawn from {sorted(_KNOWN_ALGS)}.")
    asym = algorithms[0] in _ASYM
    if any((a in _ASYM) != asym for a in algorithms):
        raise ValueError("Don't mix HS* and RS*/ES* algorithms in one decode_jwt call.")
    if not asym:
        _check_secret(secret)  # type: ignore[arg-type]
    leeway = _check_options(leeway, audience, verify_aud, typ)
    if not isinstance(token, str) or len(token) > _MAX_JWT_LENGTH or not token.isascii() or token.count(".") != 2:
        return None
    head, body, sig = token.split(".")
    header = _parse_header(head)
    if header is None:
        return None
    alg = header.get("alg")
    if not isinstance(alg, str) or alg not in algorithms:
        return None
    if typ is not None:
        given_typ = header.get("typ")
        if not isinstance(given_typ, str) or _norm_typ(given_typ) != _norm_typ(typ):
            return None
    given = _b64d_strict(sig)
    if given is None:
        return None
    # The signature covers the literal segments, so check it before parsing the
    # claims: unauthenticated claim JSON is never parsed.
    signing_input = f"{head}.{body}".encode()
    if asym:
        from . import _jwt_asym

        if len(algorithms) > 1 and not _jwt_asym.fits(alg, secret):
            return None  # the token's header picked an algorithm this key can't do
        if not _jwt_asym.verify(alg, secret, signing_input, given):
            return None
    elif not hmac.compare_digest(_jwt_sig(secret, signing_input, alg), given):  # type: ignore[arg-type]
        return None
    raw = _b64d_strict(body)
    if raw is None:
        return None
    try:
        claims = _loads(raw)
    except (ValueError, RecursionError):  # UnicodeDecodeError is a ValueError
        return None
    if not isinstance(claims, dict):
        return None
    now = time.time()
    exp, nbf, iat = claims.get("exp"), claims.get("nbf"), claims.get("iat")
    # Compare as `now - leeway >= exp` (not `now >= exp + leeway`): a huge integer
    # exp can't overflow to float this way.
    if exp is None:
        if require_exp:
            return None
    elif not _finite(exp) or now - leeway >= exp:
        return None
    if nbf is not None and (not _finite(nbf) or now + leeway < nbf):
        return None
    if iat is not None and not _finite(iat):
        return None
    if issuer is not None and claims.get("iss") != issuer:
        return None
    aud = claims.get("aud")
    if audience is not None:
        if audience != aud and not (isinstance(aud, list) and audience in aud):
            return None
    elif verify_aud and aud is not None:
        return None  # RFC 7519 §4.1.3: a token for some audience, and we didn't say we are it
    return claims


_JWK_CURVES = {"ES256": "P-256", "ES384": "P-384", "ES512": "P-521"}


def _jwk_usable(alg: str, jwk: dict[str, Any]) -> bool:
    """True if this JWK may verify a token whose header says ``alg`` (RFC 7517 §4.2-4.4)."""
    kty = jwk.get("kty")
    if alg == "EdDSA":
        fits = kty == "OKP" and jwk.get("crv") == "Ed25519"
    elif alg.startswith("ML-DSA"):
        fits = kty == "AKP" and jwk.get("alg") == alg
    elif alg[:2] in ("RS", "PS"):
        fits = kty == "RSA"
    else:
        fits = kty == "EC" and jwk.get("crv") == _JWK_CURVES[alg]
    if not fits:
        return False
    if "use" in jwk and jwk["use"] != "sig":
        return False
    # "Ed25519" is RFC 9864's fully-specified name for EdDSA over Ed25519 (Web Crypto exports it).
    if "alg" in jwk and jwk["alg"] != alg and not (alg == "EdDSA" and jwk["alg"] == "Ed25519"):
        return False
    ops = jwk.get("key_ops")
    return ops is None or (isinstance(ops, list) and "verify" in ops)


def decode_jwt_jwks(
    token: str,
    jwks: dict[str, Any],
    *,
    algorithms: tuple[str, ...] = ("RS256",),
    **options: Any,
) -> Optional[dict[str, Any]]:
    """Verify an asymmetric JWT against a JWKS document (``{"keys": [...]}``).

    The token's ``kid`` only *selects* one of the keys you already trust; the
    algorithm is still pinned by ``algorithms``. A token whose ``kid`` matches
    no key is rejected. Keys whose type doesn't fit the token's algorithm, and
    keys whose ``use``, ``alg`` or ``key_ops`` say they aren't for verifying
    that algorithm, are skipped, as are RSA keys under 2048 bits. Fetch and
    cache the JWKS yourself (it's just JSON from your identity provider's
    ``/.well-known/jwks.json``). Other ``options`` are passed to
    :func:`decode_jwt` (``issuer``, ``audience``, ``leeway``, ``typ``...).
    """
    from . import _jwt_asym

    if isinstance(algorithms, str) or not algorithms or not all(a in _ASYM for a in algorithms):
        raise ValueError("decode_jwt_jwks only supports RS/PS/ES/EdDSA/ML-DSA algorithms.")
    _check_options(
        options.get("leeway", 0), options.get("audience"), options.get("verify_aud", True), options.get("typ")
    )
    if not isinstance(token, str) or len(token) > _MAX_JWT_LENGTH or not token.isascii() or token.count(".") != 2:
        return None
    header = _parse_header(token.split(".", maxsplit=1)[0])
    if header is None:
        return None
    kid, alg = header.get("kid"), header.get("alg")
    if not isinstance(alg, str) or alg not in algorithms:
        return None
    keys = jwks.get("keys", []) if isinstance(jwks, dict) else []
    for jwk in keys if isinstance(keys, list) else []:
        if not isinstance(jwk, dict) or (kid is not None and jwk.get("kid") != kid) or not _jwk_usable(alg, jwk):
            continue
        try:
            pem = _jwt_asym.jwk_to_pem(jwk)
        except (ValueError, KeyError, TypeError):
            continue
        claims = decode_jwt(token, pem, algorithms=algorithms, **options)
        if claims is not None:
            return claims
    return None
