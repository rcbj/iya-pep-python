# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The shared AuthZEN table the Java and Rust packages decide against."""

import json
from pathlib import Path

import pytest

from iya_pep.authzen import Catalogue, Refusal, Row, Trusted, map_evaluation, outcome
from iya_pep.engine.model import Assignment, EngineDecision, EngineResponse, Names, Obligation

SUPPLIED = "urn:sts:xacml:authzen:supplied"
FIXED = [
    "urn:oasis:names:tc:xacml:1.0:subject:subject-id",
    "urn:sts:xacml:authzen:subject-type",
    "urn:oasis:names:tc:xacml:1.0:action:action-id",
    "urn:oasis:names:tc:xacml:1.0:resource:resource-id",
    "urn:sts:xacml:authzen:resource-type",
    "urn:sts:xacml:protocol",
    "urn:sts:xacml:realm",
    "urn:sts:xacml:authzen:caller",
    "urn:sts:xacml:authzen:application",
    SUPPLIED,
]
_TABLE = Path(__file__).resolve().parents[1] / "src" / "test" / "resources" / "authzen" / "authzen_cases.json"


def test_agrees_with_the_shared_authzen_table():
    table = _table()
    failures = []
    catalogue = _run_catalogue(table, failures)
    requests = _run_requests(table, failures)
    obligations = _run_obligations(table, failures)
    assert failures == [], str(len(failures)) + " mismatch(es):\n" + "\n".join(failures)
    assert catalogue == len(table["catalogue"])
    assert requests == len(table["requests"])
    assert obligations == len(table["obligations"])


def test_hands_a_step_up_in_the_services_shape():
    response = EngineResponse(
        EngineDecision.PERMIT,
        [Obligation("urn:sts:xacml:authzen:obligation:step-up", [
            Assignment("urn:sts:xacml:authzen:acr_value", None, None, Names.STRING, "urn:acr:loa2"),
            Assignment("amr_values", None, None, Names.STRING, "pwd"),
            Assignment("amr_values", None, None, Names.STRING, "otp"),
        ])],
        [],
        Names.STATUS_OK,
    )
    got = outcome(response, ["step-up"], True)
    assert got.decision is True
    assert got.fault is False
    assert got.handed[0].obligation == {
        "id": "obligation-1",
        "type": "step-up",
        "properties": {"acr_value": "urn:acr:loa2", "amr_values": ["pwd", "otp"]},
    }
    refused = outcome(response, ["step-up"], False)
    assert refused.decision is False
    assert refused.handed == []
    assert refused.undischargeable == ["urn:sts:xacml:authzen:obligation:step-up"]


def test_builds_the_request_the_container_builds():
    catalogue = Catalogue(_rows(_table()), False, [])
    body = json.loads(
        '{"subject":{"type":"user","id":"alice","properties":{"clearance":4}},'
        '"action":{"name":"read"},"resource":{"type":"document","id":"doc-1"},'
        '"context":{"application":"portal","source_ip":"192.0.2.25"}}'
    )
    request = map_evaluation(body, catalogue, _trusted()).request
    assert request.return_policy_id_list is True
    assert request.combined_decision is False
    order = []
    for category in request.categories:
        order.append(category.category + " " + str([attribute.attribute_id for attribute in category.attributes]))
    assert order == [
        Names.ACCESS_SUBJECT + " ['urn:oasis:names:tc:xacml:1.0:subject:subject-id', 'urn:sts:xacml:authzen:subject-type', 'urn:example:clearance']",
        Names.ACTION + " ['urn:oasis:names:tc:xacml:1.0:action:action-id']",
        Names.RESOURCE + " ['urn:oasis:names:tc:xacml:1.0:resource:resource-id', 'urn:sts:xacml:authzen:resource-type']",
        Names.ENVIRONMENT + " ['urn:sts:xacml:protocol', 'urn:sts:xacml:realm', 'urn:sts:xacml:authzen:caller', 'urn:sts:xacml:authzen:application', "
        + "'" + SUPPLIED + "', 'urn:example:source-ip']",
    ]
    attributes = [attribute for category in request.categories for attribute in category.attributes]
    assert all(attribute.include_in_result and attribute.issuer is None for attribute in attributes)
    clearance = next(attribute for attribute in attributes if attribute.attribute_id == "urn:example:clearance")
    assert clearance.values[0].data_type == "http://www.w3.org/2001/XMLSchema#integer"
    assert clearance.values[0].value == "4"
    bare = map_evaluation(
        json.loads('{"subject":{"type":"user","id":"a"},"action":{"name":"r"},"resource":{"type":"d","id":"1"}}'),
        catalogue,
        Trusted("", "c", "", False),
    ).request
    environment = next(category for category in bare.categories if category.category.endswith(":environment"))
    realm = next(attribute for attribute in environment.attributes if attribute.attribute_id == "urn:sts:xacml:realm")
    assert realm.values == []
    with pytest.raises(Refusal) as caught:
        map_evaluation(
            json.loads('{"subject":{"type":"user","id":"a"},"action":{"name":"r"},"resource":{"type":"d","id":"1"},"context":{"application":"other"}}'),
            catalogue,
            _trusted(),
        )
    assert caught.value.status == 403
    assert caught.value.code == "STS-AUTHZEN-0025"


def test_reads_a_pulled_catalogue():
    body = json.loads(
        '{"rows":[{"object":"resource","property":"x","attributeId":"u:1"},'
        '{"object":"resource","property":"x","attributeId":"u:2"},'
        '{"object":"subject","property":"r","attributeId":"urn:sts:xacml:role"}],'
        '"settings":{"obligationsProfile":true}}'
    )
    catalogue = Catalogue.from_pull(body)
    assert len(catalogue.rows) == 1
    assert catalogue.rows[0].attribute_id == "u:1"
    assert catalogue.obligations_profile is True
    assert Catalogue.from_pull({"rows": []}).obligations_profile is False
    with pytest.raises(Refusal):
        Catalogue.from_pull({})


def test_an_fga_application_gets_the_services_two_facts():
    catalogue = Catalogue.from_pull({"rows": [], "settings": {}, "fgaApplications": ["portal"]})
    assert catalogue.fga_applications == ["portal"]
    body = json.loads('{"subject":{"type":"user","id":"alice"},"action":{"name":"read"},"resource":{"type":"doc","id":"1"}}')
    plain = map_evaluation(body, catalogue, _trusted()).request
    fga = map_evaluation(body, catalogue, Trusted(_trusted().realm, _trusted().caller, _trusted().application, True)).request
    assert _find(plain, Names.RESOURCE, "urn:sts:xacml:fga:application") is None
    assert _find(fga, Names.RESOURCE, "urn:sts:xacml:fga:application") == ["portal"]
    assert _find(fga, Names.ENVIRONMENT, "urn:sts:xacml:fga:stage") == ["access"]
    resource = next(category for category in fga.categories if category.category == Names.RESOURCE)
    assert resource.attributes[-1].attribute_id == "urn:sts:xacml:fga:application"


def _run_catalogue(table, failures) -> int:
    passed = 0
    for one in table["catalogue"]:
        try:
            Row.read(one.get("value"))
            got = ""
        except Refusal as refusal:
            got = refusal.code
        want = _text(one, "code")
        if got == want:
            passed += 1
        else:
            failures.append("catalogue " + _what(one) + ": code " + got + ", want " + want)
    return passed


def _run_requests(table, failures) -> int:
    catalogue = Catalogue(_rows(table), False, [])
    passed = 0
    for one in table["requests"]:
        before = len(failures)
        mapped = None
        refusal = None
        try:
            mapped = map_evaluation(one.get("body"), catalogue, _trusted())
        except Refusal as caught:
            refusal = caught
        want = _text(one, "code")
        if mapped is not None and want:
            failures.append("request " + _what(one) + ": accepted, want " + want)
        elif refusal is not None and refusal.code != want:
            failures.append("request " + _what(one) + ": code " + refusal.code + ", want " + want + " (" + refusal.message + ")")
        elif refusal is not None and refusal.status != 400:
            failures.append("request " + _what(one) + ": status " + str(refusal.status) + ", want 400")
        if mapped is not None:
            if "supplied" in one and one.get("supplied") is not None:
                got = _supplied_of(mapped.request)
                if got != one.get("supplied"):
                    failures.append("request " + _what(one) + ": supplied " + str(got) + ", want " + str(one.get("supplied")))
            if "attributes" in one and one.get("attributes") is not None:
                got = _mapped_of(mapped.request)
                if got != one.get("attributes"):
                    failures.append("request " + _what(one) + ": attributes " + str(got) + ", want " + str(one.get("attributes")))
        if len(failures) == before:
            passed += 1
    return passed


def _run_obligations(table, failures) -> int:
    passed = 0
    for one in table["obligations"]:
        said = one["answer"]
        obligations = []
        listed = said.get("obligations")
        if isinstance(listed, list):
            for item in listed:
                assignments = []
                raw = item.get("assignments")
                if isinstance(raw, list):
                    for assignment in raw:
                        assignments.append(Assignment(_text(assignment, "attributeId"), None, None, Names.STRING, _text(assignment, "value")))
                obligations.append(Obligation(_text(item, "id"), assignments))
        response = EngineResponse(_decision(_text(said, "decision")), obligations, [], Names.STATUS_OK)
        supported_node = one.get("supported")
        supported = None
        if isinstance(supported_node, list):
            supported = [item for item in supported_node]
        profile = one.get("profile") is True
        got = outcome(response, supported, profile)
        expect = one["expect"]
        handed = [item.kind for item in got.handed]
        want_handed = []
        if isinstance(expect.get("handed"), list):
            want_handed = [item for item in expect["handed"] if isinstance(item, str)]
        wrong = []
        if not isinstance(expect.get("decision"), bool) or got.decision != expect.get("decision"):
            wrong.append("decision " + str(got.decision) + ", want " + str(expect.get("decision")))
        if handed != want_handed:
            wrong.append("handed " + str(handed) + ", want " + str(want_handed))
        want_problems = expect.get("problems") if isinstance(expect.get("problems"), int) and not isinstance(expect.get("problems"), bool) else 0
        if len(got.obligation_problems) != want_problems:
            wrong.append(str(len(got.obligation_problems)) + " problem(s), want " + str(expect.get("problems")))
        for index, item in enumerate(got.handed):
            obligation = item.obligation
            shaped = (
                isinstance(obligation, dict)
                and obligation.get("id") == "obligation-" + str(index + 1)
                and obligation.get("type") == item.kind
                and isinstance(obligation.get("properties"), dict)
            )
            if not shaped:
                wrong.append("handed object " + str(obligation) + " is not {id, type, properties}")
        if not wrong:
            passed += 1
        else:
            failures.append("obligations " + _what(one) + ": " + "; ".join(wrong))
    return passed


def _supplied_of(request) -> list[str]:
    values = []
    for category in request.categories:
        for attribute in category.attributes:
            if attribute.attribute_id == SUPPLIED:
                values.extend(value.value for value in attribute.values)
    return values


def _mapped_of(request) -> list[dict]:
    mapped = []
    for category in request.categories:
        for attribute in category.attributes:
            if attribute.attribute_id in FIXED:
                continue
            mapped.append({"attributeId": attribute.attribute_id, "values": [value.value for value in attribute.values]})
    return mapped


def _rows(table) -> list[Row]:
    return [Row.read(value) for value in table["rows"]]


def _trusted() -> Trusted:
    return Trusted("acme", "cn=pep-1,ou=users,dc=acme", "portal", False)


def _decision(name: str) -> EngineDecision:
    return {
        "Permit": EngineDecision.PERMIT,
        "Deny": EngineDecision.DENY,
        "NotApplicable": EngineDecision.NOT_APPLICABLE,
    }.get(name, EngineDecision.INDETERMINATE)


def _find(request, category: str, attribute_id: str):
    for one in request.categories:
        if one.category != category:
            continue
        for attribute in one.attributes:
            if attribute.attribute_id == attribute_id:
                return [value.value for value in attribute.values]
    return None


def _what(one) -> str:
    text = _text(one, "what")
    return "?" if not text else text


def _text(node, field: str) -> str:
    if not isinstance(node, dict):
        return ""
    value = node.get(field)
    return value if isinstance(value, str) else ""


def _table():
    return json.loads(_TABLE.read_text(encoding="utf-8"))
