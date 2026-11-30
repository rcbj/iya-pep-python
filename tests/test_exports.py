# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The thumbprint helpers a host library compares its own keys with, exported as Rust's lib.rs does."""

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

import iya_pep


def _ec_pem() -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode("ascii")


def test_the_thumbprint_helpers_are_exported():
    assert "jwk_thumbprint" in iya_pep.__all__
    assert "pem_thumbprint" in iya_pep.__all__
    from iya_pep import jwk_thumbprint, pem_thumbprint
    from iya_pep.signing import SigningKey

    pem = _ec_pem()
    key = SigningKey.from_pem(pem)
    assert pem_thumbprint(pem) == key.thumbprint()
    assert jwk_thumbprint(key.jwk()) == key.thumbprint()
    assert pem_thumbprint("garbage") is None
    assert jwk_thumbprint({"kty": "oct", "k": "AA"}) is None
