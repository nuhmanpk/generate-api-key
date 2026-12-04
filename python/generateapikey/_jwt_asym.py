"""RS/PS/ES 256-384-512, EdDSA and ML-DSA signing for ``encode_jwt`` / ``decode_jwt``.

Needs ``pip install "generateapikey[crypto]"``; imported lazily so the core stays dependency-free.
ML-DSA-44/65/87 (FIPS 204, post-quantum; JOSE per RFC 9964) need ``cryptography>=48``.
"""

from __future__ import annotations

from functools import cache, lru_cache
from typing import Any, Union

__all__ = ["ASYM_ALGS", "fits", "sign", "verify"]

MLDSA_ALGS = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")
ASYM_ALGS = ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA", *MLDSA_ALGS)
_CURVES = {"ES256": ("secp256r1", 32), "ES384": ("secp384r1", 48), "ES512": ("secp521r1", 66)}


def _crypto() -> Any:
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
    except ImportError as exc:  # pragma: no cover
        raise ImportError('RS/ES JWT algorithms need: pip install "generateapikey[crypto]"') from exc
    return hashes, serialization, ec, padding, rsa, utils


def _mldsa(alg: str) -> tuple[Any, Any]:
    """(private class, public class) for an ML-DSA algorithm."""
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
    except ImportError as exc:
        raise ImportError(f'{alg} needs cryptography>=48: pip install -U "cryptography>=48"') from exc
    n = alg[-2:]
    return getattr(mldsa, f"MLDSA{n}PrivateKey"), getattr(mldsa, f"MLDSA{n}PublicKey")


def _hash(alg: str) -> Any:
    hashes = _crypto()[0]
    return {"256": hashes.SHA256, "384": hashes.SHA384, "512": hashes.SHA512}[alg[2:]]()


def _rsa_padding(alg: str) -> Any:
    padding = _crypto()[3]
    if alg.startswith("RS"):
        return padding.PKCS1v15()
    h = _hash(alg)
    return padding.PSS(mgf=padding.MGF1(h), salt_length=h.digest_size)


def _pem(key: Union[str, bytes]) -> bytes:
    return key.encode() if isinstance(key, str) else key


@lru_cache(maxsize=64)
def _load_private(pem: bytes) -> Any:
    """Parse a private PEM once. Loading an RSA key re-checks it (~50 ms), so cache it like the JS port."""
    return _crypto()[1].load_pem_private_key(pem, password=None)


@lru_cache(maxsize=64)
def _load_public(pem: bytes) -> Any:
    """Public key from a public PEM, or the public half of a private PEM."""
    serialization = _crypto()[1]
    try:
        return serialization.load_pem_public_key(pem)
    except ValueError:
        return _load_private(pem).public_key()


def _check_curve(alg: str, key: Any) -> None:
    if alg in _CURVES and key.curve.name != _CURVES[alg][0]:
        raise ValueError(f"{alg} requires a {_CURVES[alg][0]} key.")


@cache
def _params(alg: str) -> tuple[Any, Any, tuple[Any, ...]]:
    """(private key class, public key class, extra sign/verify args), resolved once per algorithm.

    cryptography's hash, padding and ECDSA objects are immutable, so sharing them is safe.
    Exceptions (e.g. ImportError for ML-DSA on cryptography<48) aren't cached.
    """
    if alg in MLDSA_ALGS:
        priv, pub = _mldsa(alg)
        return priv, pub, ()  # empty context, as RFC 9964 requires
    _, _serialization, ec, _padding, rsa, _utils = _crypto()
    if alg == "EdDSA":
        from cryptography.hazmat.primitives.asymmetric import ed25519

        return ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey, ()
    if alg[:2] in ("RS", "PS"):
        return rsa.RSAPrivateKey, rsa.RSAPublicKey, (_rsa_padding(alg), _hash(alg))
    return ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey, (ec.ECDSA(_hash(alg)),)


def _kind(alg: str) -> str:
    """Key description for error messages ("an RSA", "an EC", "an Ed25519", "an ML-DSA-65")."""
    if alg in MLDSA_ALGS:
        return f"an {alg}"
    if alg == "EdDSA":
        return "an Ed25519"
    return "an RSA" if alg[:2] in ("RS", "PS") else "an EC"


def _check_rsa_size(alg: str, key: Any) -> None:
    # RFC 7518 §3.3: RSA keys MUST be >= 2048 bits; enforced on sign and verify alike.
    if alg[:2] in ("RS", "PS") and key.key_size < 2048:
        raise ValueError("RSA keys must be at least 2048 bits.")


def sign(alg: str, private_key: Union[str, bytes], data: bytes) -> bytes:
    priv_cls, _, args = _params(alg)
    key = _load_private(_pem(private_key))
    if not isinstance(key, priv_cls):
        raise ValueError(f"{alg} requires {_kind(alg)} private key.")
    if alg in _CURVES:
        _check_curve(alg, key)
        r, s = _crypto()[5].decode_dss_signature(key.sign(data, *args))
        size = _CURVES[alg][1]
        return int(r).to_bytes(size, "big") + int(s).to_bytes(size, "big")
    _check_rsa_size(alg, key)
    return bytes(key.sign(data, *args))


def fits(alg: str, public_key: Union[str, bytes]) -> bool:
    """True if the key's type (and curve / parameter set) is the one ``alg`` needs.

    Raises only for a key that can't be parsed at all.
    """
    key = _load_public(_pem(public_key))
    if not isinstance(key, _params(alg)[1]):
        return False
    return alg not in _CURVES or key.curve.name == _CURVES[alg][0]


def verify(alg: str, public_key: Union[str, bytes], data: bytes, signature: bytes) -> bool:
    """True if valid. Raises ValueError for an unusable key; never for a bad signature."""
    from cryptography.exceptions import InvalidSignature

    _, pub_cls, args = _params(alg)
    key = _load_public(_pem(public_key))
    if not isinstance(key, pub_cls):
        raise ValueError(f"{alg} requires {_kind(alg)} key.")
    _check_rsa_size(alg, key)
    if alg in _CURVES:
        _check_curve(alg, key)
        size = _CURVES[alg][1]
        if len(signature) != 2 * size:
            return False
        r, s = int.from_bytes(signature[:size], "big"), int.from_bytes(signature[size:], "big")
        signature = _crypto()[5].encode_dss_signature(r, s)
    try:
        key.verify(signature, data, *args)
    except InvalidSignature:
        return False
    return True


def _b64u(n: int) -> str:
    import base64

    raw = n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _int(s: str) -> int:
    import base64

    return int.from_bytes(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)), "big")


def jwk_to_pem(jwk: dict[str, Any]) -> bytes:
    """Convert a public JWK (RSA, EC, OKP/Ed25519 or AKP/ML-DSA) to a PEM public key."""
    import base64

    _, serialization, ec, _padding, rsa, _utils = _crypto()
    kty = jwk.get("kty")
    if kty == "RSA":
        key: Any = rsa.RSAPublicNumbers(_int(jwk["e"]), _int(jwk["n"])).public_key()
        if key.key_size < 2048:
            raise ValueError("RSA keys must be at least 2048 bits.")
    elif kty == "EC":
        curve = {"P-256": ec.SECP256R1, "P-384": ec.SECP384R1, "P-521": ec.SECP521R1}[jwk["crv"]]()
        key = ec.EllipticCurvePublicNumbers(_int(jwk["x"]), _int(jwk["y"]), curve).public_key()
    elif kty == "OKP" and jwk.get("crv") == "Ed25519":
        from cryptography.hazmat.primitives.asymmetric import ed25519

        raw = base64.urlsafe_b64decode(jwk["x"] + "=" * (-len(jwk["x"]) % 4))
        key = ed25519.Ed25519PublicKey.from_public_bytes(raw)
    elif kty == "AKP" and jwk.get("alg") in MLDSA_ALGS:
        pub = jwk["pub"]
        key = _mldsa(jwk["alg"])[1].from_public_bytes(base64.urlsafe_b64decode(pub + "=" * (-len(pub) % 4)))
    else:
        raise ValueError(f"unsupported JWK: kty={kty!r}")
    return bytes(key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
