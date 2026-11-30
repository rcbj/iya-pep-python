# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The PEP's own key. It signs the self-assertion and every DPoP proof."""

from __future__ import annotations

import base64
import hashlib
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa, utils
from cryptography.hazmat.primitives.asymmetric.ec import SECP256R1

from iya_pep.errors import PepException
from iya_pep.jsonutil import dumps, is_object, is_text

MIN_RSA_BITS = 2048


class SigningKey:
    def __init__(self, key, alg: str, jwk: dict, thumbprint: str) -> None:
        self._key = key
        self._alg = alg
        self._jwk = jwk
        self._thumbprint = thumbprint

    @staticmethod
    def from_pem(pem: str | None) -> "SigningKey":
        try:
            key = serialization.load_pem_private_key((pem or "").encode("utf-8"), password=None)
        except Exception:
            raise _neither() from None
        if isinstance(key, ec.EllipticCurvePrivateKey):
            if not isinstance(key.curve, SECP256R1) or key.curve.key_size != 256:
                raise _neither()
            return _ec(key)
        if isinstance(key, rsa.RSAPrivateKey):
            bits = key.key_size
            if bits < MIN_RSA_BITS:
                raise PepException("config", "the assertion key is RSA of " + str(bits) + " bits; at least " + str(MIN_RSA_BITS) + " are required")
            return _rsa(key)
        raise _neither()

    def alg(self) -> str:
        return self._alg

    def jwk(self) -> dict:
        return dict(self._jwk)

    def thumbprint(self) -> str:
        return self._thumbprint

    def jws(self, header, claims) -> str:
        signed = dict(header) if is_object(header) else {}
        signed["alg"] = self._alg
        payload = claims if is_object(claims) else {}
        signing_input = b64url(_json_bytes(signed)) + "." + b64url(_json_bytes(payload))
        data = signing_input.encode("utf-8")
        if self._alg == "ES256":
            der = self._key.sign(data, ec.ECDSA(hashes.SHA256()))
            r, s = utils.decode_dss_signature(der)
            signature = _fixed_int(r, 32) + _fixed_int(s, 32)
        else:
            signature = self._key.sign(data, padding(), hashes.SHA256())
        return signing_input + "." + b64url(signature)


def padding():
    from cryptography.hazmat.primitives.asymmetric import padding as pad
    return pad.PKCS1v15()


def jwk_thumbprint(jwk) -> str | None:
    if not is_object(jwk):
        return None
    kty = jwk.get("kty") if is_text(jwk.get("kty")) else None
    if kty is None:
        return None
    canonical = None
    if kty == "EC":
        crv, x, y = jwk.get("crv"), jwk.get("x"), jwk.get("y")
        if is_text(crv) and is_text(x) and is_text(y):
            canonical = '{"crv":"' + crv + '","kty":"EC","x":"' + x + '","y":"' + y + '"}'
    elif kty == "RSA":
        e, n = jwk.get("e"), jwk.get("n")
        if is_text(e) and is_text(n):
            canonical = '{"e":"' + e + '","kty":"RSA","n":"' + n + '"}'
    elif kty == "OKP":
        crv, x = jwk.get("crv"), jwk.get("x")
        if is_text(crv) and is_text(x):
            canonical = '{"crv":"' + crv + '","kty":"OKP","x":"' + x + '"}'
    if canonical is None:
        return None
    return b64url(hashlib.sha256(canonical.encode("utf-8")).digest())


def pem_thumbprint(pem: str | None) -> str | None:
    try:
        return SigningKey.from_pem(pem).thumbprint()
    except PepException:
        return None


def random_id() -> str:
    return os.urandom(16).hex()


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64url_decode(text: str | None) -> bytes:
    padded = text or ""
    mod = len(padded) % 4
    if mod:
        padded += "=" * (4 - mod)
    return base64.urlsafe_b64decode(padded)


def _ec(key: ec.EllipticCurvePrivateKey) -> SigningKey:
    public = key.public_key().public_numbers()
    x = b64url(_fixed_int(public.x, 32))
    y = b64url(_fixed_int(public.y, 32))
    canonical = '{"crv":"P-256","kty":"EC","x":"' + x + '","y":"' + y + '"}'
    jwk = {"kty": "EC", "crv": "P-256", "x": x, "y": y}
    return SigningKey(key, "ES256", jwk, b64url(hashlib.sha256(canonical.encode("utf-8")).digest()))


def _rsa(key: rsa.RSAPrivateKey) -> SigningKey:
    numbers = key.public_key().public_numbers()
    n = b64url(_unsigned(numbers.n))
    e = b64url(_unsigned(numbers.e))
    canonical = '{"e":"' + e + '","kty":"RSA","n":"' + n + '"}'
    jwk = {"kty": "RSA", "n": n, "e": e}
    return SigningKey(key, "RS256", jwk, b64url(hashlib.sha256(canonical.encode("utf-8")).digest()))


def _fixed_int(value: int, size: int) -> bytes:
    raw = value.to_bytes(size + 1, "big") if value.bit_length() > size * 8 else value.to_bytes(size, "big")
    return raw[-size:]


def _unsigned(value: int) -> bytes:
    if value == 0:
        return b"\x00"
    return value.to_bytes((value.bit_length() + 7) // 8, "big")


def _json_bytes(node) -> bytes:
    try:
        return dumps({} if node is None else node).encode("utf-8")
    except Exception:
        return b""


def _neither() -> PepException:
    return PepException("config", "the assertion key is neither an EC P-256 nor an RSA private key in PEM")
