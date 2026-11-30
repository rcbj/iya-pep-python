# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""One credential: an RFC 7523 self-assertion for a DPoP-bound token, on every call."""

from __future__ import annotations

import hashlib
import threading
import time
from enum import Enum
from pathlib import Path
from urllib.parse import urlsplit

from iya_pep.errors import PepException
from iya_pep.http import Answer, Body, Field, HttpClient, htu
from iya_pep.jsonutil import is_integral, is_object, is_text
from iya_pep.signing import SigningKey, b64url, random_id

TOKEN_PATH = "/oauth2/token"
_JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer"
_ASSERTION_LIFETIME_S = 120
_RENEW_BEFORE_S = 30
_REFUSED_HOLD_S = 5


class Audience(Enum):
    """The three audiences a token is asked for."""

    PEP = "xacml:pep"
    AUDIT = "xacml:pep-audit"
    ACCESS = "authzen:evaluate"

    def index(self) -> int:
        return list(Audience).index(self)

    def path(self) -> str:
        if self is Audience.PEP:
            return "/xacml/pep"
        if self is Audience.AUDIT:
            return "/admin-api"
        return "/access/v1"

    def scope(self) -> str:
        return self.value


class Credential:
    def __init__(self, name: str, client_id: str, base: str, key_path: Path, client: HttpClient, key: "_Loaded") -> None:
        self._name = name
        self._client_id = client_id
        self._base = base
        self._key_path = key_path
        self._client = client
        self._key_lock = threading.Lock()
        self._key = key
        self._token_lock = threading.Lock()
        self._tokens: list[_Held | None] = [None, None, None]
        self._refused: list[_Refused | None] = [None, None, None]
        self._gates = [threading.Lock(), threading.Lock(), threading.Lock()]
        self._nonce_lock = threading.Lock()
        self._nonces: dict[str, str] = {}

    @staticmethod
    def create(config, client: HttpClient) -> "Credential":
        path = Path(config.assertion_key)
        return Credential(config.name, config.client_id, config.base(), path, client, _read_key(path))

    def thumbprint(self) -> str:
        with self._key_lock:
            return self._key.key.thumbprint()

    def reload_key(self) -> bool:
        modified = _mtime(self._key_path)
        with self._key_lock:
            if _same_time(modified, self._key.modified):
                return False
        loaded = _read_key(self._key_path)
        with self._key_lock:
            changed = self._key.key.thumbprint() != loaded.key.thumbprint()
            self._key = loaded
        if changed:
            with self._token_lock:
                self._tokens = [None, None, None]
        return changed

    def drop_token(self, audience: Audience, token: str) -> None:
        with self._token_lock:
            held = self._tokens[audience.index()]
            if held is not None and held.value == token:
                self._tokens[audience.index()] = None

    def holds(self, audience: Audience) -> bool:
        return self._fresh(audience) is not None

    def token(self, audience: Audience) -> str:
        held = self._fresh(audience)
        if held is not None:
            return held
        with self._gates[audience.index()]:
            held = self._fresh(audience)
            if held is not None:
                return held
            with self._token_lock:
                refused = self._refused[audience.index()]
                if refused is not None and time.monotonic() < refused.until:
                    raise PepException("refused", refused.why)
            try:
                fetched = self._fetch(audience)
            except PepException as error:
                if error.code() == "refused":
                    with self._token_lock:
                        self._refused[audience.index()] = _Refused(time.monotonic() + _REFUSED_HOLD_S, error.detail())
                raise
            with self._token_lock:
                self._tokens[audience.index()] = fetched
                self._refused[audience.index()] = None
            return fetched.value

    def call(self, audience: Audience, method: str, url: str, accept: str, extra: list[Field] | None, body: Body | None) -> Answer:
        role = audience.scope()
        nonce_retried = False
        token_replaced = False
        while True:
            token = self.token(audience)
            nonce = self._nonce(url, role)
            headers = [
                Field("Authorization", "DPoP " + token),
                Field("DPoP", self._proof(method, url, token, nonce)),
                Field("Accept", accept),
            ]
            if extra:
                headers.extend(extra)
            answer = self._client.send(method, url, headers, body)
            self._remember_nonce(url, role, answer)
            if answer.status == 401:
                challenge = (answer.www_authenticate or "").lower()
                if "use_dpop_nonce" in challenge and not nonce_retried and answer.dpop_nonce:
                    nonce_retried = True
                    continue
                if "invalid_token" in challenge and not token_replaced:
                    token_replaced = True
                    self.drop_token(audience, token)
                    continue
            return answer

    def _fetch(self, audience: Audience) -> "_Held":
        token_url = self._base + TOKEN_PATH
        retried = False
        while True:
            nonce = self._nonce(token_url, "token")
            dpop = self._proof("POST", token_url, None, nonce)
            form = [
                Field("grant_type", _JWT_BEARER),
                Field("assertion", self._assertion(token_url)),
                Field("client_id", self._client_id),
                Field("scope", audience.scope()),
                Field("resource", self._base + audience.path()),
            ]
            headers = [Field("DPoP", dpop), Field("Accept", "application/json")]
            answer = self._client.send("POST", token_url, headers, Body.form(form))
            self._remember_nonce(token_url, "token", answer)
            json = answer.json()
            error = _text(json, "error")
            if answer.status == 400 and error == "use_dpop_nonce" and not retried and answer.dpop_nonce:
                retried = True
                continue
            if answer.status != 200:
                description = _text(json, "error_description")
                message = (
                    "the token endpoint refused " + audience.scope() + " for " + self._name + ": "
                    + str(answer.status) + " " + error + " " + description
                ).rstrip()
                raise PepException("refused", message)
            value = _text(json, "access_token")
            if not value:
                raise PepException("transport", "the token endpoint answered 200 without an access_token")
            kind = _text(json, "token_type")
            if kind.lower() != "dpop":
                raise PepException("refused", "the token endpoint issued a token that is not DPoP-bound")
            expires_in = 60
            if is_object(json):
                expires = json.get("expires_in")
                if is_integral(expires) and expires >= 0:
                    expires_in = expires
            life = max(0, expires_in - _RENEW_BEFORE_S)
            return _Held(value, time.monotonic() + life)

    def _fresh(self, audience: Audience) -> str | None:
        with self._token_lock:
            held = self._tokens[audience.index()]
            if held is not None and time.monotonic() < held.renew_at:
                return held.value
            return None

    def _proof(self, method: str, url: str, token: str | None, nonce: str | None) -> str:
        signing = self._signing_key()
        claims = {"jti": random_id(), "htm": method, "htu": htu(url), "iat": _now_seconds()}
        if token is not None:
            claims["ath"] = b64url(hashlib.sha256(token.encode("utf-8")).digest())
        if nonce is not None:
            claims["nonce"] = nonce
        header = {"typ": "dpop+jwt", "jwk": signing.jwk()}
        return signing.jws(header, claims)

    def _assertion(self, audience: str) -> str:
        now = _now_seconds()
        claims = {
            "iss": self._name,
            "sub": self._name,
            "aud": audience,
            "iat": now,
            "exp": now + _ASSERTION_LIFETIME_S,
            "jti": random_id(),
        }
        return self._signing_key().jws({"typ": "JWT"}, claims)

    def _signing_key(self) -> SigningKey:
        with self._key_lock:
            return self._key.key

    def _nonce(self, url: str, role: str) -> str | None:
        with self._nonce_lock:
            return self._nonces.get(_origin(url) + " " + role)

    def _remember_nonce(self, url: str, role: str, answer: Answer) -> None:
        nonce = "" if answer.dpop_nonce is None else answer.dpop_nonce.strip()
        if nonce:
            with self._nonce_lock:
                self._nonces[_origin(url) + " " + role] = nonce


class _Held:
    def __init__(self, value: str, renew_at: float) -> None:
        self.value = value
        self.renew_at = renew_at


class _Refused:
    def __init__(self, until: float, why: str) -> None:
        self.until = until
        self.why = why


class _Loaded:
    def __init__(self, key: SigningKey, modified: int | None) -> None:
        self.key = key
        self.modified = modified


def _text(node, field: str) -> str:
    if not is_object(node):
        return ""
    value = node.get(field)
    return value if is_text(value) else ""


def _now_seconds() -> int:
    return int(time.time())


def _origin(url: str) -> str:
    try:
        parsed = urlsplit(url)
        if not parsed.scheme or not parsed.hostname:
            return ""
        if parsed.port is None:
            return parsed.scheme + "://" + parsed.hostname
        return parsed.scheme + "://" + parsed.hostname + ":" + str(parsed.port)
    except Exception:
        return ""


def _read_key(path: Path) -> _Loaded:
    modified = _mtime(path)
    try:
        pem = path.read_text(encoding="utf-8")
    except Exception as error:
        raise PepException("config", "the assertion key " + str(path) + " could not be read: " + str(error)) from None
    return _Loaded(SigningKey.from_pem(pem), modified)


def _mtime(path: Path) -> int | None:
    try:
        return path.stat().st_mtime_ns
    except Exception:
        return None


def _same_time(left: int | None, right: int | None) -> bool:
    return left == right
