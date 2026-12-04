"""JWT / signed-token hardening (spec v3): every bad token returns None, programmer errors raise."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time

import pytest

from generateapikey import decode_jwt, decode_jwt_jwks, encode_jwt, generate_signed_token, verify_signed_token
from generateapikey import tokens as T

SECRET = "s" * 32
NOW = int(time.time())
GOOD = {"sub": "u", "exp": NOW + 600}


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def seg(obj: object) -> str:
    return b64(json.dumps(obj, separators=(",", ":")).encode())


def hs(header: object, claims: object, *, secret: str = SECRET, raw_head: bytes = b"", raw_body: bytes = b"") -> str:
    si = f"{b64(raw_head) if raw_head else seg(header)}.{b64(raw_body) if raw_body else seg(claims)}"
    return f"{si}.{b64(hmac.new(secret.encode(), si.encode(), hashlib.sha256).digest())}"


def _crypto():
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    return serialization, ec, rsa


def _pair(priv):
    serialization, _, _ = _crypto()
    private = priv.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()
    public = (
        priv.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )
    return private, public


@pytest.fixture(scope="module")
def rsa_keys():
    _, _, rsa = _crypto()
    priv = rsa.generate_private_key(65537, 2048)
    return (priv, *_pair(priv))


@pytest.fixture(scope="module")
def ec_keys():
    _, ec, _ = _crypto()
    priv = ec.generate_private_key(ec.SECP256R1())
    return (priv, *_pair(priv))


def rsa_jwk(priv, **extra) -> dict:
    n = priv.public_key().public_numbers().n
    return {"kty": "RSA", "n": b64(n.to_bytes((n.bit_length() + 7) // 8, "big")), "e": "AQAB", **extra}


def ec_jwk(priv, **extra) -> dict:
    nums = priv.public_key().public_numbers()
    return {
        "kty": "EC",
        "crv": "P-256",
        "x": b64(nums.x.to_bytes(32, "big")),
        "y": b64(nums.y.to_bytes(32, "big")),
        **extra,
    }


# ---- S1 / PY-SEC-1: deep nesting never raises ----
DEEP = b'{"a":' + b"[" * 5500 + b"]" * 5500 + b"}"


def test_deeply_nested_header_returns_none(rsa_keys):
    _, _, public = rsa_keys
    tok = hs(None, GOOD, raw_head=DEEP)
    assert len(tok) <= T._MAX_JWT_LENGTH
    assert decode_jwt(tok, SECRET) is None
    assert decode_jwt(tok, public, algorithms=("RS256",)) is None
    assert decode_jwt_jwks(tok, {"keys": []}) is None
    bare = b64(b"[" * 5000) + ".e30.AAAA"
    assert decode_jwt(bare, SECRET) is None
    assert decode_jwt_jwks(bare, {"keys": []}) is None


def test_deeply_nested_claims_return_none_even_when_signed():
    tok = hs({"alg": "HS256"}, None, raw_body=b"[" * 5000 + b"]" * 5000)
    assert len(tok) <= T._MAX_JWT_LENGTH
    assert decode_jwt(tok, SECRET) is None
    body = b64(b'{"d":' + b"[" * 2900 + b"]" * 2900 + b',"p":"default"}')
    signed = f"{body}.{T._sign(SECRET, body)}"
    assert len(signed) <= T._MAX_TOKEN_LENGTH
    assert verify_signed_token(signed, SECRET) is None


def test_claims_are_not_parsed_before_the_signature(monkeypatch):
    calls = []
    real = T._loads
    monkeypatch.setattr(T, "_loads", lambda raw: calls.append(raw) or real(raw))
    tok = encode_jwt({"a": 1}, SECRET)
    h, b, _ = tok.split(".")
    assert decode_jwt(f"{h}.{b}.{b64(b'x' * 32)}", SECRET) is None
    assert calls == []  # default header took the fast path; claims never parsed
    assert decode_jwt(tok, SECRET) is not None and len(calls) == 1


def test_jwks_has_the_length_cap(rsa_keys):
    priv, private, _ = rsa_keys
    jwks = {"keys": [rsa_jwk(priv)]}
    tok = encode_jwt({"pad": "x" * 9000}, private, algorithm="RS256")
    assert decode_jwt_jwks(tok, jwks) is not None
    big = encode_jwt({"pad": "x" * 13000}, private, algorithm="RS256")
    assert len(big) > T._MAX_JWT_LENGTH
    assert decode_jwt_jwks(big, jwks) is None


# ---- S2: crit ----
@pytest.mark.parametrize(
    "header",
    [
        {"alg": "HS256", "crit": ["x"], "x": 1},
        {"alg": "HS256", "crit": []},
        {"alg": "HS256", "crit": "x"},
        {"alg": "HS256", "b64": False, "crit": ["b64"]},
    ],
)
def test_crit_header_rejected(header):
    assert decode_jwt(hs(header, GOOD), SECRET) is None


def test_crit_header_rejected_by_jwks_and_refused_by_encode(rsa_keys):
    priv, private, _ = rsa_keys
    head = seg({"alg": "RS256", "crit": ["exp"]})
    assert decode_jwt_jwks(f"{head}.{seg(GOOD)}.AAAA", {"keys": [rsa_jwk(priv)]}) is None
    with pytest.raises(ValueError, match="crit"):
        encode_jwt({}, SECRET, headers={"crit": ["x"]})
    with pytest.raises(ValueError, match="crit"):
        encode_jwt({}, private, algorithm="RS256", headers={"crit": []})


# ---- S3: non-finite numbers ----
@pytest.mark.parametrize(
    "raw",
    [
        b'{"exp":NaN}',
        b'{"exp":Infinity}',
        b'{"exp":-Infinity}',
        b'{"exp":1e400}',
        b'{"exp":%d,"nbf":NaN}' % (NOW + 600),
        b'{"exp":%d,"nbf":-1e400}' % (NOW + 600),
        b'{"exp":%d,"iat":NaN}' % (NOW + 600),
        b'{"exp":%d,"iat":1e400}' % (NOW + 600),
        b'{"exp":%d,"x":NaN}' % (NOW + 600),
    ],
)
def test_non_finite_time_claims_rejected(raw):
    assert decode_jwt(hs({"alg": "HS256"}, None, raw_body=raw), SECRET) is None


def test_signed_token_non_finite_exp_rejected():
    for raw in (b'{"d":{},"exp":NaN,"jti":"x","p":"default"}', b'{"d":{},"exp":1e400,"jti":"x","p":"default"}'):
        body = b64(raw)
        assert verify_signed_token(f"{body}.{T._sign(SECRET, body)}", SECRET) is None
    body = b64(b'{"d":{},"exp":true,"jti":"x","p":"default"}')
    assert verify_signed_token(f"{body}.{T._sign(SECRET, body)}", SECRET) is None


def test_encoders_refuse_nan_and_infinity():
    for bad in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ValueError):
            encode_jwt({"exp": bad}, SECRET)
        with pytest.raises(ValueError):
            encode_jwt({"x": [bad]}, SECRET)
        with pytest.raises(ValueError):
            generate_signed_token(SECRET, {"x": bad})


def test_huge_integer_exp_never_raises():
    # Too big for a float = not finite (JavaScript parses it to Infinity): rejected, never raises.
    tok = hs({"alg": "HS256"}, {"exp": 10**400})
    assert decode_jwt(tok, SECRET, leeway=5.5) is None
    tok = hs({"alg": "HS256"}, {"exp": NOW + 600, "nbf": -(10**400)})
    assert decode_jwt(tok, SECRET, leeway=1.5) is None
    tok = hs({"alg": "HS256"}, {"exp": NOW + 600, "iat": 10**400})
    assert decode_jwt(tok, SECRET, leeway=1.5) is None
    # Big but representable: fine (and compared without overflow).
    tok = hs({"alg": "HS256"}, {"exp": 10**300, "nbf": -(10**300), "iat": 10**300})
    assert decode_jwt(tok, SECRET, leeway=1.5) is not None


def test_jwks_accepts_rfc9864_ed25519_alg():
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    priv = ed25519.Ed25519PrivateKey.generate()
    pem = priv.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()
    raw = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    jwk = {"kty": "OKP", "crv": "Ed25519", "x": b64(raw)}
    tok = encode_jwt({"sub": "1"}, pem, algorithm="EdDSA")
    for alg, ok in (("EdDSA", True), ("Ed25519", True), ("Ed448", False), ("ES256", False)):
        got = decode_jwt_jwks(tok, {"keys": [{**jwk, "alg": alg}]}, algorithms=("EdDSA",))
        assert (got is not None) is ok, alg


# ---- S4: attacker-picked alg that doesn't fit the key ----
def test_multi_alg_key_mismatch_returns_none(rsa_keys, ec_keys):
    _, _, rsa_public = rsa_keys
    _, ec_private, ec_public = ec_keys
    es = encode_jwt({"a": 1}, ec_private, algorithm="ES256")
    assert decode_jwt(es, rsa_public, algorithms=("RS256", "ES256")) is None
    assert decode_jwt(es, ec_public, algorithms=("RS256", "ES256")) == decode_jwt(es, ec_public, algorithms=("ES256",))
    # wrong curve picked by the header
    forged = f"{seg({'alg': 'ES384'})}.{seg(GOOD)}.{b64(b'0' * 96)}"
    assert decode_jwt(forged, ec_public, algorithms=("ES256", "ES384")) is None
    # one pinned algorithm: the caller's misconfiguration still raises
    with pytest.raises(ValueError, match="RSA"):
        decode_jwt(f"{seg({'alg': 'RS256'})}.{seg(GOOD)}.AAAA", ec_public, algorithms=("RS256",))
    # an unparsable key is always the caller's mistake
    with pytest.raises(ValueError):
        decode_jwt(es, "not a pem", algorithms=("RS256", "ES256"))


def test_jwks_skips_keys_of_the_wrong_type(rsa_keys, ec_keys):
    rsa_priv, _, _ = rsa_keys
    ec_priv, ec_private, _ = ec_keys
    jwks = {"keys": [rsa_jwk(rsa_priv), ec_jwk(ec_priv)]}  # no kids
    tok = encode_jwt({"a": 1}, ec_private, algorithm="ES256")
    assert decode_jwt_jwks(tok, jwks, algorithms=("RS256", "ES256"))["a"] == 1
    assert decode_jwt_jwks(tok, {"keys": [rsa_jwk(rsa_priv)]}, algorithms=("RS256", "ES256")) is None
    assert decode_jwt_jwks(tok, {"keys": [rsa_jwk(rsa_priv)]}, algorithms=("ES256",)) is None
    assert decode_jwt_jwks(tok, jwks, algorithms=("RS256",)) is None  # header alg not allowed
    junk = {"keys": [{"kty": "RSA", "n": 5, "e": "AQAB"}, {"kty": "EC", "crv": "P-256"}, "x", None]}
    assert decode_jwt_jwks(tok, junk, algorithms=("ES256",)) is None
    assert decode_jwt_jwks(tok, {"keys": "nope"}, algorithms=("ES256",)) is None
    with pytest.raises(ValueError):
        decode_jwt_jwks(tok, jwks, algorithms=("ES256", "HS256"))
    with pytest.raises(ValueError):
        decode_jwt_jwks(tok, jwks, algorithms=())


# ---- S5: canonical base64url ----
def test_signature_encoding_is_canonical():
    tok = encode_jwt({"sub": "u"}, SECRET)
    h, b, s = tok.split(".")
    assert decode_jwt(tok, SECRET) is not None
    last = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    bumped = s[:-1] + last[last.index(s[-1]) + 1]  # same bytes, non-zero trailing bits
    assert T._b64d(bumped) == T._b64d(s)
    for mutated in (s + "!!!!", s[:5] + "*" + s[5:], s + "=", s + "==", s.replace("-", "+").replace("_", "/"), bumped):
        if mutated != s:
            assert decode_jwt(f"{h}.{b}.{mutated}", SECRET) is None, mutated
    assert decode_jwt(f"{h}.{b}=.{s}", SECRET) is None
    assert decode_jwt(f"{h}.{b}.{s}A", SECRET) is None  # impossible length


def test_strict_b64_helper():
    for raw in (b"", b"a", b"ab", b"abc", bytes(range(256))):
        assert T._b64d_strict(b64(raw)) == raw
    for bad in ("A", "AB==", "AB=", "A+", "A/", "AB C", "AF", "AAB", "é"):
        assert T._b64d_strict(bad) is None, bad


def test_asym_signature_encoding_is_canonical(ec_keys):
    _, private, public = ec_keys
    tok = encode_jwt({"a": 1}, private, algorithm="ES256")
    h, b, s = tok.split(".")
    assert decode_jwt(f"{h}.{b}.{s}=", public, algorithms=("ES256",)) is None
    assert decode_jwt(f"{h}.{b}.{s}!", public, algorithms=("ES256",)) is None


# ---- S6: public keys as HMAC secrets ----
def test_public_key_text_refused_as_hmac_secret(rsa_keys):
    _, _, public = rsa_keys
    ssh = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
    jwk = '{"kty":"RSA","n":"0vx7agoebGcQSuu","e":"AQAB"}'
    for key in (
        public,
        "  \n" + public,
        ssh,
        "ssh-rsa AAAAB3NzaC1yc2E" + "A" * 20,
        "ecdsa-sha2-nistp256 AAAA" * 2,
        jwk,
    ):
        with pytest.raises(ValueError, match="PEM, SSH or JWK"):
            encode_jwt({}, key)
        with pytest.raises(ValueError, match="PEM, SSH or JWK"):
            decode_jwt("a.b.c", key)
        with pytest.raises(ValueError, match="PEM, SSH or JWK"):
            generate_signed_token(key)
        with pytest.raises(ValueError, match="PEM, SSH or JWK"):
            verify_signed_token("a.b", key)
    assert decode_jwt(encode_jwt({}, "-" * 32), "-" * 32) is not None  # only real key prefixes


# ---- S7: aud and iat ----
def test_unexpected_audience_rejected():
    for aud in ("x", ["x"], []):
        tok = encode_jwt({"aud": aud}, SECRET)
        assert decode_jwt(tok, SECRET) is None
        assert decode_jwt(tok, SECRET, verify_aud=False) is not None
    assert decode_jwt(encode_jwt({"aud": "x"}, SECRET), SECRET, audience="x") is not None
    assert decode_jwt(encode_jwt({"aud": None}, SECRET), SECRET) is not None  # null = absent
    assert decode_jwt(encode_jwt({}, SECRET), SECRET) is not None
    with pytest.raises(ValueError, match="verify_aud"):
        decode_jwt(encode_jwt({}, SECRET), SECRET, audience="x", verify_aud=False)


def test_unexpected_audience_rejected_via_jwks(rsa_keys):
    priv, private, _ = rsa_keys
    tok = encode_jwt({"a": 1}, private, algorithm="RS256", audience="api")
    jwks = {"keys": [rsa_jwk(priv)]}
    assert decode_jwt_jwks(tok, jwks) is None
    assert decode_jwt_jwks(tok, jwks, audience="api") is not None
    assert decode_jwt_jwks(tok, jwks, verify_aud=False) is not None


@pytest.mark.parametrize("iat", ["x", True, None, [1], {"a": 1}])
def test_iat_must_be_a_number(iat):
    tok = hs({"alg": "HS256"}, {**GOOD, "iat": iat})
    assert (decode_jwt(tok, SECRET) is None) == (iat is not None)


def test_future_iat_is_not_rejected():
    assert decode_jwt(hs({"alg": "HS256"}, {**GOOD, "iat": NOW + 10**6}), SECRET) is not None


# ---- S8: RSA size and JWK use/alg/key_ops ----
def test_small_rsa_key_refused_on_verify():
    _, _, rsa = _crypto()
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    small = rsa.generate_private_key(65537, 1024)
    _, public = _pair(small)
    si = f"{seg({'alg': 'RS256'})}.{seg(GOOD)}"
    tok = f"{si}.{b64(small.sign(si.encode(), padding.PKCS1v15(), hashes.SHA256()))}"
    with pytest.raises(ValueError, match="2048"):
        decode_jwt(tok, public, algorithms=("RS256",))
    with pytest.raises(ValueError, match="2048"):
        decode_jwt(tok, public, algorithms=("RS256", "PS256"))
    assert decode_jwt_jwks(tok, {"keys": [rsa_jwk(small)]}) is None  # skipped, not raised


def test_jwks_honours_use_alg_and_key_ops(rsa_keys):
    priv, private, _ = rsa_keys
    tok = encode_jwt({"a": 1}, private, algorithm="PS256", headers={"kid": "k"})
    algs = ("PS256", "RS256")

    def ok(**extra):
        return decode_jwt_jwks(tok, {"keys": [rsa_jwk(priv, kid="k", **extra)]}, algorithms=algs) is not None

    assert ok()
    assert ok(use="sig", alg="PS256", key_ops=["verify"])
    assert not ok(use="enc")
    assert not ok(alg="RS256")
    assert not ok(key_ops=["sign"])
    assert not ok(key_ops="verify")
    # a skipped key doesn't hide a usable one
    jwks = {"keys": [rsa_jwk(priv, kid="k", use="enc"), rsa_jwk(priv, kid="k", alg="PS256")]}
    assert decode_jwt_jwks(tok, jwks, algorithms=algs) is not None


# ---- S9: leeway validation ----
@pytest.mark.parametrize("leeway", [float("nan"), float("inf"), -1, True, "5", None, 10**400])
def test_bad_leeway_raises(leeway):
    tok = encode_jwt({"exp": NOW - 10}, SECRET)
    with pytest.raises(ValueError, match="leeway"):
        decode_jwt(tok, SECRET, leeway=leeway)
    with pytest.raises(ValueError, match="leeway"):
        decode_jwt_jwks(tok, {"keys": []}, leeway=leeway)


def test_leeway_still_works():
    tok = encode_jwt({"exp": NOW - 10}, SECRET)
    assert decode_jwt(tok, SECRET, leeway=60) is not None
    assert decode_jwt(tok, SECRET, leeway=0.5) is None
    nbf = encode_jwt({"nbf": NOW + 10}, SECRET)
    assert decode_jwt(nbf, SECRET) is None and decode_jwt(nbf, SECRET, leeway=60) is not None


# ---- S11: explicit typing ----
@pytest.mark.parametrize(
    ("header_typ", "wanted", "accepted"),
    [
        ("at+jwt", "at+jwt", True),
        ("AT+JWT", "at+jwt", True),
        ("application/at+jwt", "at+jwt", True),
        ("at+jwt", "application/AT+JWT", True),
        ("JWT", "at+jwt", False),
        (None, "at+jwt", False),
        (5, "at+jwt", False),
        ("JWT", "jwt", True),
    ],
)
def test_typ_option(header_typ, wanted, accepted):
    header = {"alg": "HS256"} if header_typ is None else {"alg": "HS256", "typ": header_typ}
    tok = hs(header, GOOD)
    assert (decode_jwt(tok, SECRET, typ=wanted) is not None) is accepted
    assert decode_jwt(tok, SECRET) is not None  # no typ policy by default


def test_typ_option_on_our_own_tokens_and_bad_values():
    tok = encode_jwt({}, SECRET)  # default header: fast path
    assert decode_jwt(tok, SECRET, typ="JWT") is not None
    assert decode_jwt(tok, SECRET, typ="at+jwt") is None
    for bad in ("", 5):
        with pytest.raises(ValueError, match="typ"):
            decode_jwt(tok, SECRET, typ=bad)


# ---- PY-PERF-3: same bytes as before, fast paths don't change acceptance ----
def _old_encode(claims, secret, alg, headers, now):
    payload = {**claims}
    payload.setdefault("iat", now)
    payload.setdefault("exp", int(now + 15 * 60))
    typ = (headers or {}).get("typ")
    header = {**(headers or {}), "alg": alg, "typ": typ if isinstance(typ, str) else "JWT"}  # v3: string typ kept

    def enc(obj):
        return b64(json.dumps(obj, separators=(",", ":")).encode())

    si = f"{enc(header)}.{enc(payload)}"
    digest = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}[alg]
    return f"{si}.{b64(hmac.new(secret.encode(), si.encode(), digest).digest())}"


@pytest.mark.parametrize("alg", ["HS256", "HS384", "HS512"])
@pytest.mark.parametrize("headers", [None, {}, {"kid": "k1"}, {"typ": "x", "alg": "none", "kid": "é"}])
def test_encode_is_byte_identical_to_the_old_encoder(monkeypatch, alg, headers):
    monkeypatch.setattr(time, "time", lambda: 1_700_000_000.7)
    claims = {"sub": "ü", "n": [1, 2.5, None, True], "nested": {"b": 1, "a": 2}}
    assert encode_jwt(claims, SECRET, algorithm=alg, headers=headers) == _old_encode(
        claims, SECRET, alg, headers, 1_700_000_000
    )


def test_default_header_fast_path_matches_slow_path():
    for alg in ("HS256", "HS384", "HS512"):
        assert T._DEFAULT_HEADER[alg] == seg({"alg": alg, "typ": "JWT"})
    reordered = hs({"typ": "JWT", "alg": "HS256"}, GOOD)  # not our canonical string: slow path
    assert decode_jwt(reordered, SECRET) == GOOD
    assert decode_jwt(hs({"alg": "HS384", "typ": "JWT"}, GOOD), SECRET) is None  # alg still pinned


# ---- PY-PERF-5: cached per-algorithm parameters ----
def test_asym_params_are_cached_and_errors_keep_their_wording(rsa_keys, ec_keys):
    pytest.importorskip("cryptography")
    from generateapikey import _jwt_asym

    assert _jwt_asym._params("RS256") is _jwt_asym._params("RS256")
    _, rsa_private, rsa_public = rsa_keys
    _, ec_private, ec_public = ec_keys
    with pytest.raises(ValueError, match=r"^ES256 requires an EC private key\.$"):
        encode_jwt({}, rsa_private, algorithm="ES256")
    with pytest.raises(ValueError, match=r"^RS256 requires an RSA private key\.$"):
        encode_jwt({}, ec_private, algorithm="RS256")
    with pytest.raises(ValueError, match=r"^EdDSA requires an Ed25519 key\.$"):
        _jwt_asym.verify("EdDSA", ec_public, b"", b"")
    with pytest.raises(ValueError, match=r"^PS256 requires an RSA key\.$"):
        _jwt_asym.verify("PS256", ec_public, b"", b"")
    assert _jwt_asym.fits("RS256", rsa_public) and not _jwt_asym.fits("ES256", rsa_public)
    assert _jwt_asym.fits("ES256", ec_public) and not _jwt_asym.fits("ES384", ec_public)
    for alg in ("RS256", "PS384", "ES256"):
        key = rsa_private if alg[0] in "RP" else ec_private
        pub = rsa_public if alg[0] in "RP" else ec_public
        tok = encode_jwt({"a": 1}, key, algorithm=alg)
        assert decode_jwt(tok, pub, algorithms=(alg,))["a"] == 1


def test_encode_keeps_string_typ_header():
    t = encode_jwt({"sub": "u", "aud": "a"}, SECRET, headers={"typ": "at+jwt", "kid": "k"})
    head = json.loads(base64.urlsafe_b64decode(t.split(".")[0] + "=="))
    assert head == {"typ": "at+jwt", "kid": "k", "alg": "HS256"}
    assert decode_jwt(t, SECRET, typ="at+jwt", audience="a") is not None
    assert decode_jwt(t, SECRET, typ="application/AT+JWT", audience="a") is not None
    assert decode_jwt(t, SECRET, typ="JWT", audience="a") is None
    # a non-string typ still falls back to "JWT"
    t2 = encode_jwt({"sub": "u"}, SECRET, headers={"typ": 1})
    assert decode_jwt(t2, SECRET, typ="JWT") is not None


@pytest.mark.parametrize("codec", ["utf-16", "utf-16-le", "utf-16-be", "utf-32"])
def test_non_utf8_segments_rejected(codec):
    body = json.dumps(GOOD).encode(codec)
    assert decode_jwt(hs({"alg": "HS256"}, None, raw_body=body), SECRET) is None
    head = json.dumps({"alg": "HS256"}).encode(codec)
    assert decode_jwt(hs(None, GOOD, raw_head=head), SECRET) is None


def test_utf8_bom_ignored():
    body = json.dumps(GOOD).encode("utf-8-sig")
    assert decode_jwt(hs({"alg": "HS256"}, None, raw_body=body), SECRET) == GOOD
