# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT

import pytest

from iya_pep.config import PepConfig
from iya_pep.errors import PepException
from iya_pep.mode import Mode


def test_a_section_reads_with_defaults_and_refuses_unknown_members():
    defaults = PepConfig.from_json({"name": "pep-1", "assertionKey": "/k.pem"}, "https://sts.example/realm/r1/", "app")
    assert defaults.mode is Mode.LOCAL
    central = PepConfig.from_json(
        {"name": "pep-1", "assertionKey": "/k.pem", "mode": "central"},
        "https://sts.example/realm/r1/",
        "app",
    )
    assert central.client_id == "sts-remote-pep"
    assert central.base() == "https://sts.example/realm/r1"
    assert central.realm() == "r1"
    assert central.fallback_poll_ms == 300_000
    with pytest.raises(PepException) as caught:
        PepConfig.from_json({"name": "p", "assertionKey": "k", "polIntervalMs": 5}, "https://s", "a")
    assert "polIntervalMs" in caught.value.detail()


def test_bad_values_are_refused():
    with pytest.raises(PepException):
        _read({"mode": "remote"})
    with pytest.raises(PepException):
        _read({"name": "a b"})
    with pytest.raises(PepException):
        _read({"pdpUrl": "ftp://x"})
    with pytest.raises(PepException):
        _read({"pollIntervalMs": 10})
    with pytest.raises(PepException):
        _read({"permitCacheMs": 120000})
    with pytest.raises(PepException):
        _read({"application": ""})
    bare = _read({})
    assert bare.realm() == ""


def _read(extra: dict) -> PepConfig:
    section = {"name": "pep-1", "assertionKey": "/k.pem", "mode": "central"}
    section.update(extra)
    return PepConfig.from_json(section, "https://sts.example", "app")
