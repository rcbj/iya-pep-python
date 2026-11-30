# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT

import json
from pathlib import Path

from iya_pep.authzen import outcome
from iya_pep.engine.model import EngineDecision, EngineResponse, Names, Obligation

_TABLE = Path(__file__).resolve().parents[1] / "src" / "test" / "resources" / "corpus" / "enforcement.json"


def test_every_row_of_the_table_is_enforced_deny_biased():
    table = json.loads(_TABLE.read_text(encoding="utf-8"))
    cases = table["cases"]
    assert len(cases) == 7
    wrong = []
    for index, one in enumerate(cases):
        status = (
            "urn:oasis:names:tc:xacml:1.0:status:missing-attribute"
            if one["decision"] == "Indeterminate"
            else Names.STATUS_OK
        )
        response = EngineResponse(_decision(one["decision"]), _obligations(one.get("obligations")), [], status)
        got = outcome(response, None, False)
        if got.decision != one["deny-biased"]:
            wrong.append("case " + str(index) + ": allowed " + str(got.decision))
    assert wrong == []


def test_only_a_processing_or_syntax_error_is_a_fault():
    missing = outcome(_indeterminate("urn:oasis:names:tc:xacml:1.0:status:missing-attribute"), None, False)
    assert missing.decision is False
    assert missing.fault is False
    for status in (
        "urn:oasis:names:tc:xacml:1.0:status:processing-error",
        "urn:oasis:names:tc:xacml:1.0:status:syntax-error",
    ):
        got = outcome(_indeterminate(status), None, False)
        assert got.decision is False
        assert got.fault is True


def _indeterminate(status: str) -> EngineResponse:
    return EngineResponse(EngineDecision.INDETERMINATE, [], [], status)


def _decision(name: str) -> EngineDecision:
    return {
        "Permit": EngineDecision.PERMIT,
        "Deny": EngineDecision.DENY,
        "NotApplicable": EngineDecision.NOT_APPLICABLE,
    }.get(name, EngineDecision.INDETERMINATE)


def _obligations(listed) -> list[Obligation]:
    if not isinstance(listed, list):
        return []
    return [Obligation(item, []) for item in listed]
