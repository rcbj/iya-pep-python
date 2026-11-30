# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from iya_pep.errors import PepException
from iya_pep.signing import SigningKey, b64url_decode, jwk_thumbprint, pem_thumbprint
from support import ec_pem


def test_an_ec_key_signs_es256_with_a_64_byte_signature():
    key = SigningKey.from_pem(ec_pem(7))
    assert key.alg() == "ES256"
    jws = key.jws({"typ": "JWT"}, {"a": 1})
    parts = jws.split(".")
    assert len(parts) == 3
    assert len(b64url_decode(parts[2])) == 64
    import json
    header = json.loads(b64url_decode(parts[0]))
    assert header["alg"] == "ES256"
    assert key.thumbprint() == jwk_thumbprint(key.jwk())


def test_a_pem_thumbprint_is_the_keys():
    pem = ec_pem(7)
    key = SigningKey.from_pem(pem)
    assert key.thumbprint() == pem_thumbprint(pem)
    assert pem_thumbprint("garbage") is None


def test_a_small_rsa_key_and_garbage_are_refused():
    small = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    pem = small.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    with pytest.raises(PepException) as caught:
        SigningKey.from_pem(pem)
    assert "1024" in caught.value.detail()
    with pytest.raises(PepException) as garbage:
        SigningKey.from_pem("not a key")
    assert garbage.value.code() == "config"


def test_an_rsa_key_signs_rs256_and_has_a_stable_thumbprint():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    loaded = SigningKey.from_pem(pem)
    assert loaded.alg() == "RS256"
    assert loaded.thumbprint() == jwk_thumbprint(loaded.jwk())
