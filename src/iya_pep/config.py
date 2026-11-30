# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The pep section of a library's configuration. JSON members are camelCase."""

from __future__ import annotations

from urllib.parse import urlsplit

from iya_pep.errors import PepException
from iya_pep.jsonutil import is_array, is_bool, is_integral, is_object, is_text
from iya_pep.mode import Mode

DEFAULT_CLIENT_ID = "sts-remote-pep"
DEFAULT_POLL_INTERVAL_MS = 15_000
DEFAULT_FALLBACK_POLL_MS = 300_000
DEFAULT_HEARTBEAT_INTERVAL_MS = 30_000
DEFAULT_TIMEOUT_MS = 10_000
MAX_PERMIT_CACHE_MS = 60_000
DEFAULT_PERMIT_CACHE_MAX_ENTRIES = 10_000
MAX_PERMIT_CACHE_MAX_ENTRIES = 1_000_000

_KNOWN = {
    "name", "mode", "assertionKey", "clientId", "pdpUrl", "application",
    "pollIntervalMs", "fallbackPollMs", "heartbeatIntervalMs", "decisionRecords",
    "permitCacheMs", "permitCacheMaxEntries", "signals", "supportedObligations", "tlsCa", "timeoutMs",
}


class PepConfig:
    def __init__(self, name: str | None, mode: Mode | None, assertion_key: str | None, pdp_url: str | None, application: str | None) -> None:
        self.name = "" if name is None else name
        self.mode = Mode.LOCAL if mode is None else mode
        self.assertion_key = "" if assertion_key is None else assertion_key
        self.client_id = DEFAULT_CLIENT_ID
        self.pdp_url = "" if pdp_url is None else pdp_url
        self.application = "" if application is None else application
        self.poll_interval_ms = DEFAULT_POLL_INTERVAL_MS
        self.fallback_poll_ms = DEFAULT_FALLBACK_POLL_MS
        self.heartbeat_interval_ms = DEFAULT_HEARTBEAT_INTERVAL_MS
        self.decision_records = True
        self.permit_cache_ms = 0
        self.permit_cache_max_entries = DEFAULT_PERMIT_CACHE_MAX_ENTRIES
        self.signals = False
        self.supported_obligations: list[str] = []
        self.tls_ca = ""
        self.timeout_ms = DEFAULT_TIMEOUT_MS

    @staticmethod
    def from_json(section, default_pdp_url: str | None = "", default_application: str | None = "") -> "PepConfig":
        if not is_object(section):
            raise PepException("config", "pep must be an object")
        for key in section:
            if key not in _KNOWN:
                raise PepException("config", "pep." + key + " is not a setting")
        mode = Mode.parse(_text(section, "mode", "local"))
        config = PepConfig(
            _text(section, "name", ""),
            mode,
            _text(section, "assertionKey", ""),
            _text(section, "pdpUrl", "" if default_pdp_url is None else default_pdp_url),
            _text(section, "application", "" if default_application is None else default_application),
        )
        config.client_id = _text(section, "clientId", DEFAULT_CLIENT_ID)
        config.poll_interval_ms = _number(section, "pollIntervalMs", DEFAULT_POLL_INTERVAL_MS)
        config.fallback_poll_ms = _number(section, "fallbackPollMs", DEFAULT_FALLBACK_POLL_MS)
        config.heartbeat_interval_ms = _number(section, "heartbeatIntervalMs", DEFAULT_HEARTBEAT_INTERVAL_MS)
        config.decision_records = _flag(section, "decisionRecords", True)
        config.permit_cache_ms = _number(section, "permitCacheMs", 0)
        config.permit_cache_max_entries = _number(section, "permitCacheMaxEntries", DEFAULT_PERMIT_CACHE_MAX_ENTRIES)
        config.signals = _flag(section, "signals", False)
        config.supported_obligations = _obligations(section.get("supportedObligations"))
        config.tls_ca = _text(section, "tlsCa", "")
        config.timeout_ms = _number(section, "timeoutMs", DEFAULT_TIMEOUT_MS)
        config.validate()
        return config

    def validate(self) -> None:
        if not self.name or len(self.name) > 128 or not _name_chars(self.name):
            raise PepException("config", "pep.name must be 1 to 128 characters of [A-Za-z0-9._-]")
        if not self.assertion_key:
            raise PepException("config", "pep.assertionKey must name the PEP's private key file")
        if not self.client_id:
            raise PepException("config", "pep.clientId must not be empty")
        if not _http_url(self.pdp_url):
            raise PepException("config", 'pep.pdpUrl "' + str(self.pdp_url) + '" is not an http(s) URL without a query')
        if not self.application:
            raise PepException("config", "pep.application must name the application the PEP is bound to")
        _check_interval("pollIntervalMs", self.poll_interval_ms, 1000)
        _check_interval("fallbackPollMs", self.fallback_poll_ms, 1000)
        _check_interval("heartbeatIntervalMs", self.heartbeat_interval_ms, 1000)
        _check_interval("timeoutMs", self.timeout_ms, 100)
        if self.permit_cache_ms > MAX_PERMIT_CACHE_MS:
            raise PepException("config", "pep.permitCacheMs must be at most " + str(MAX_PERMIT_CACHE_MS))
        if (
            not isinstance(self.permit_cache_max_entries, int)
            or isinstance(self.permit_cache_max_entries, bool)
            or self.permit_cache_max_entries < 1
            or self.permit_cache_max_entries > MAX_PERMIT_CACHE_MAX_ENTRIES
        ):
            raise PepException("config", "pep.permitCacheMaxEntries must be from 1 to " + str(MAX_PERMIT_CACHE_MAX_ENTRIES))
        if self.permit_cache_ms > 0 and self.mode is Mode.LOCAL:
            raise PepException("config", "pep.permitCacheMs is for central mode; a local PEP decides in process")

    def base(self) -> str:
        url = "" if self.pdp_url is None else self.pdp_url
        while url.endswith("/"):
            url = url[:-1]
        return url

    def realm(self) -> str:
        try:
            path = urlsplit(self.pdp_url).path or ""
            parts = [segment for segment in path.split("/") if segment]
            for i, segment in enumerate(parts):
                if segment == "realm":
                    return parts[i + 1] if i + 1 < len(parts) else ""
            return ""
        except Exception:
            return ""


def _check_interval(key: str, value: int, minimum: int) -> None:
    if value < minimum or value > 86_400_000:
        raise PepException("config", "pep." + key + " must be from " + str(minimum) + " to 86400000")


def _name_chars(name: str) -> bool:
    for char in name:
        if not (("A" <= char <= "Z") or ("a" <= char <= "z") or ("0" <= char <= "9") or char in "._-"):
            return False
    return True


def _http_url(url: str | None) -> bool:
    if not url:
        return False
    try:
        parsed = urlsplit(url)
    except Exception:
        return False
    if parsed.scheme not in ("https", "http"):
        return False
    if not parsed.hostname:
        return False
    if parsed.query or parsed.fragment:
        return False
    return True


def _text(section: dict, key: str, fallback: str) -> str:
    if key not in section or section[key] is None:
        return fallback
    value = section[key]
    if not is_text(value):
        raise PepException("config", "pep." + key + " must be a string")
    return value


def _number(section: dict, key: str, fallback: int) -> int:
    if key not in section or section[key] is None:
        return fallback
    value = section[key]
    # Only a JSON integer: 15000.0 is refused, as Rust's Value::as_u64 refuses
    # every JSON float, integral or not.
    if not is_integral(value) or value < 0 or value > 9_223_372_036_854_775_807:
        raise PepException("config", "pep." + key + " must be a non-negative integer")
    return int(value)


def _flag(section: dict, key: str, fallback: bool) -> bool:
    if key not in section or section[key] is None:
        return fallback
    value = section[key]
    if not is_bool(value):
        raise PepException("config", "pep." + key + " must be true or false")
    return bool(value)


def _obligations(value) -> list[str]:
    if value is None:
        return []
    if not is_array(value):
        raise PepException("config", "pep.supportedObligations must be an array")
    out = []
    for item in value:
        if not is_text(item):
            raise PepException("config", "pep.supportedObligations must be strings")
        out.append(item)
    return out
