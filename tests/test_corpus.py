# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The pinned conformance corpus: every OASIS case must get the reference answer."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

import pytest

from iya_pep.engine.model import (
    Assignment,
    Attribute,
    AttributeValue,
    Category,
    CompileException,
    EngineDecision,
    NoResolver,
    Obligation,
    PolicyDocument,
    Request,
)
from iya_pep.engine.policies import Policies

CORPUS_VERSION = 1
CORPUS_SHA256 = "d28672aefda0f4c4d6135afce21ac32030b66f4502043d5ebc6f17351d31cc91"

_ROOT = Path(__file__).resolve().parents[1]
_CORPUS = _ROOT / "src" / "test" / "resources" / "corpus"


def _read(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def _manifest():
    return _read(_CORPUS / "MANIFEST.json")


def _cases() -> list[Path]:
    return sorted(path for path in (_CORPUS / "oasis").iterdir() if path.name.endswith(".json"))


def _string(node: dict, key: str) -> str:
    value = node.get(key)
    if not isinstance(value, str):
        raise AssertionError("missing string " + key)
    return value


def _optional(node: dict, key: str) -> str | None:
    value = node.get(key)
    if not isinstance(value, str):
        return None
    return value


def _array(node: dict, key: str) -> list:
    value = node.get(key)
    return value if isinstance(value, list) else []


def _bool(node: dict, key: str) -> bool:
    return bool(node.get(key, False))


def _policies(case: dict) -> list[PolicyDocument]:
    rows = []
    for policy in _array(case, "policies"):
        rows.append(PolicyDocument(
            _string(policy, "policyId"),
            _string(policy, "kind"),
            _string(policy, "version"),
            _bool(policy, "isRoot"),
            _string(policy, "document"),
        ))
    return rows


def _request(case: dict) -> Request:
    body = case["request"]
    categories = []
    for category in _array(body, "categories"):
        attributes = []
        for attribute in _array(category, "attributes"):
            values = [AttributeValue(_string(value, "dataType"), _string(value, "value")) for value in _array(attribute, "values")]
            attributes.append(Attribute(_string(attribute, "attributeId"), _optional(attribute, "issuer"), _bool(attribute, "includeInResult"), values))
        categories.append(Category(_string(category, "category"), _bool(category, "hasContent"), attributes))
    return Request(_bool(body, "returnPolicyIdList"), _bool(body, "combinedDecision"), categories)


def _obligations(items) -> list[Obligation]:
    out = []
    if not isinstance(items, list):
        return out
    for obligation in items:
        assignments = [
            Assignment(
                _string(item, "attributeId"),
                _optional(item, "category"),
                _optional(item, "issuer"),
                _string(item, "dataType"),
                _string(item, "value"),
            )
            for item in _array(obligation, "assignments")
        ]
        out.append(Obligation(_string(obligation, "id"), assignments))
    return out


def _same_multiset(expected, got, same) -> bool:
    if len(expected) != len(got):
        return False
    used = [False] * len(got)
    for item in expected:
        found = False
        for i, other in enumerate(got):
            if not used[i] and same(item, other):
                used[i] = True
                found = True
                break
        if not found:
            return False
    return True


def _same_obligation(left: Obligation, right: Obligation) -> bool:
    return left.id == right.id and _same_multiset(left.assignments, right.assignments, lambda a, b: a == b)


def _decision(text: str) -> EngineDecision:
    return {
        "Permit": EngineDecision.PERMIT,
        "Deny": EngineDecision.DENY,
        "NotApplicable": EngineDecision.NOT_APPLICABLE,
        "Indeterminate": EngineDecision.INDETERMINATE,
    }[text]


def _show(obligations: list[Obligation]) -> str:
    parts = []
    for obligation in obligations:
        body = ", ".join(
            assignment.attribute_id + "@" + str(assignment.category) + "/" + str(assignment.issuer) + " " + assignment.data_type + "=" + assignment.value
            for assignment in obligation.assignments
        )
        parts.append(obligation.id + "{" + body + "}")
    return "[" + ", ".join(parts) + "]"


def test_the_manifest_is_the_pinned_corpus():
    manifest = _manifest()
    assert manifest["version"] == CORPUS_VERSION
    assert manifest["sha256"] == CORPUS_SHA256


def test_every_case_file_is_present():
    assert len(_cases()) == _manifest()["cases"]["oasis"]


def test_every_oasis_case_gets_the_reference_answer():
    manifest = _manifest()
    now = datetime.fromisoformat(manifest["now"].replace("Z", "+00:00"))
    files = _cases()
    mismatches = []
    for path in files:
        case = _read(path)
        name = _string(case, "name")
        try:
            compiled = Policies.compile(_policies(case))
        except CompileException as error:
            mismatches.append(name + ": does not compile: " + str(error))
            continue
        except Exception as error:
            mismatches.append(name + ": does not compile: " + repr(error))
            continue
        try:
            response = compiled.evaluate(_request(case), now, NoResolver())
        except Exception as error:
            mismatches.append(name + ": evaluation failed: " + repr(error))
            continue
        expected = case["expected"]
        want = _decision(expected.get("decision") or "")
        if response.decision is not want:
            mismatches.append(name + ": decision " + want.as_string() + ", got " + response.decision.as_string())
        for key in ("obligations", "advice"):
            want_items = _obligations(expected.get(key))
            got = response.obligations if key == "obligations" else response.advice
            if not _same_multiset(want_items, got, _same_obligation):
                mismatches.append(name + ": " + key + " " + _show(want_items) + ", got " + _show(got))
    if mismatches:
        pytest.fail(str(len(mismatches)) + " of " + str(len(files)) + " cases differ from the reference:\n" + "\n".join(mismatches))
    assert files
