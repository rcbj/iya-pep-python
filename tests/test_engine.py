# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""What the corpus does not pin down: designators, compile errors, the status code, the target index."""

from datetime import datetime, timezone

import pytest

from iya_pep.engine.model import (
    Attribute,
    AttributeValue,
    Category,
    CompileException,
    Designator,
    EngineDecision,
    Names,
    NoResolver,
    PolicyDocument,
    Request,
    Resolver,
)
from iya_pep.engine.policies import Policies

NS = 'xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17"'
F = "urn:oasis:names:tc:xacml:1.0:function:"
INTEGER = "http://www.w3.org/2001/XMLSchema#integer"


def _row(policy_id: str, is_root: bool, document: str) -> PolicyDocument:
    kind = "PolicySet" if document.lstrip().startswith("<PolicySet") else "Policy"
    return PolicyDocument(policy_id, kind, "1.0", is_root, document)


def _designator(category: str, attribute_id: str, data_type: str, must: bool) -> str:
    return (
        '<AttributeDesignator Category="' + category + '" AttributeId="' + attribute_id
        + '" DataType="' + data_type + '" MustBePresent="' + str(must).lower() + '"/>'
    )


def _permit_for(policy_id: str, who: str) -> str:
    return (
        "<Policy " + NS + ' PolicyId="' + policy_id
        + '" RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-overrides">'
        + '<Target><AnyOf><AllOf><Match MatchId="' + F + 'string-equal"><AttributeValue DataType="'
        + Names.STRING + '">' + who + "</AttributeValue>"
        + _designator(Names.ACCESS_SUBJECT, "subject-id", Names.STRING, False)
        + "</Match></AllOf></AnyOf></Target><Rule RuleId=\"r\" Effect=\"Permit\"/></Policy>"
    )


def _subject(subject_id: str) -> Request:
    return Request(False, False, [Category(Names.ACCESS_SUBJECT, False, [
        Attribute("subject-id", None, False, [AttributeValue.string(subject_id)]),
    ])])


def _set_of(policy_id: str, alg: str, children: str) -> str:
    return (
        "<PolicySet " + NS + ' PolicySetId="' + policy_id + '" PolicyCombiningAlgId="urn:oasis:names:tc:xacml:'
        + alg + '"><Target/>' + children + "</PolicySet>"
    )


def test_designators_cover_referenced_policies_conditions_variables_and_obligations():
    referenced = (
        "<Policy " + NS + ' PolicyId="p" RuleCombiningAlgId="urn:oasis:names:tc:xacml:1.0:rule-combining-algorithm:first-applicable">'
        + '<VariableDefinition VariableId="age"><Apply FunctionId="' + F + 'integer-one-and-only">'
        + _designator(Names.ACCESS_SUBJECT, "age", INTEGER, True)
        + "</Apply></VariableDefinition>"
        + '<Rule RuleId="r" Effect="Permit"><Condition><Apply FunctionId="' + F + 'integer-greater-than">'
        + '<VariableReference VariableId="age"/><AttributeValue DataType="' + INTEGER + '">17</AttributeValue></Apply></Condition>'
        + '<ObligationExpressions><ObligationExpression ObligationId="o" FulfillOn="Permit">'
        + '<AttributeAssignmentExpression AttributeId="mail">'
        + _designator(Names.ACCESS_SUBJECT, "mail", Names.STRING, False)
        + "</AttributeAssignmentExpression></ObligationExpression></ObligationExpressions></Rule></Policy>"
    )
    root = _set_of("root", "3.0:policy-combining-algorithm:deny-overrides", '<PolicyIdReference>p</PolicyIdReference>' + _permit_for("inline", "alice"))
    policies = Policies.compile([_row("root", True, root), _row("p", False, referenced)])
    assert policies.size() == 2
    ids = [found.attribute_id for found in policies.designators(Names.ACCESS_SUBJECT)]
    assert ids == ["age", "mail", "subject-id"]
    assert policies.designators(Names.RESOURCE) == []
    request = _subject("bob")
    request.categories[0].attributes.append(Attribute("age", None, False, [AttributeValue(INTEGER, "42")]))
    response = policies.evaluate(request, datetime(1970, 1, 1, tzinfo=timezone.utc), NoResolver())
    assert response.decision is EngineDecision.PERMIT
    assert len(response.obligations) == 1
    assert response.obligations[0].assignments == []
    assert response.status_code == Names.STATUS_OK


def test_a_compile_error_names_its_policy():
    bad = _permit_for("broken", "x").replace("string-equal", "string-equal-ish")
    root = _set_of("root", "3.0:policy-combining-algorithm:deny-overrides", "<PolicyIdReference>broken</PolicyIdReference>")
    with pytest.raises(CompileException) as caught:
        Policies.compile([_row("root", True, root), _row("broken", False, bad)])
    assert caught.value.policy_id == "broken"
    assert "string-equal-ish" in caught.value.message
    with pytest.raises(CompileException) as missing:
        Policies.compile([_row("root", True, root)])
    assert missing.value.policy_id == "root"
    assert "broken" in missing.value.message
    looped = _set_of("a", "3.0:policy-combining-algorithm:deny-overrides", "<PolicySetIdReference>a</PolicySetIdReference>")
    with pytest.raises(CompileException) as loop:
        Policies.compile([_row("a", True, looped)])
    assert loop.value.policy_id == "a"
    with pytest.raises(CompileException) as truncated:
        Policies.compile([_row("x", True, "<Policy")])
    assert truncated.value.policy_id == "x"
    cyclic = (
        "<Policy " + NS + ' PolicyId="v" RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-overrides">'
        + '<VariableDefinition VariableId="a"><VariableReference VariableId="b"/></VariableDefinition>'
        + '<VariableDefinition VariableId="b"><Apply FunctionId="' + F + 'not"><VariableReference VariableId="a"/></Apply></VariableDefinition></Policy>'
    )
    with pytest.raises(CompileException) as cycle:
        Policies.compile([_row("v", True, cyclic)])
    assert "VariableDefinition" in cycle.value.message


def test_a_missing_must_be_present_attribute_is_missing_attribute():
    policy = (
        "<Policy " + NS + ' PolicyId="p" RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-overrides">'
        + '<Rule RuleId="r" Effect="Permit"><Condition><Apply FunctionId="' + F + 'string-is-in"><AttributeValue DataType="'
        + Names.STRING + '">a</AttributeValue>' + _designator(Names.RESOURCE, "owner", Names.STRING, True)
        + "</Apply></Condition></Rule></Policy>"
    )
    policies = Policies.compile([_row("p", True, policy)])
    response = policies.evaluate(_subject("alice"), datetime(1970, 1, 1, tzinfo=timezone.utc), NoResolver())
    assert response.decision is EngineDecision.INDETERMINATE
    assert response.status_code == "urn:oasis:names:tc:xacml:1.0:status:missing-attribute"

    class Owner(Resolver):
        def resolve(self, designator: Designator):
            if designator.attribute_id == "owner":
                return [AttributeValue.string("a")]
            return None

    response = policies.evaluate(_subject("alice"), datetime(1970, 1, 1, tzinfo=timezone.utc), Owner())
    assert response.decision is EngineDecision.PERMIT


def test_the_target_index_skips_only_what_cannot_match():
    children = "".join(_permit_for("p" + str(i), "user" + str(i)) for i in range(20))
    children += _permit_for("catch", "user7").replace('Effect="Permit"', 'Effect="Deny"')
    root = _set_of("root", "1.0:policy-combining-algorithm:first-applicable", children)
    policies = Policies.compile([_row("root", True, root)])
    assert policies.tree.nodes[policies.tree.root].index is not None
    epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
    assert policies.evaluate(_subject("user3"), epoch, NoResolver()).decision is EngineDecision.PERMIT
    assert policies.evaluate(_subject("user19"), epoch, NoResolver()).decision is EngineDecision.PERMIT
    assert policies.evaluate(_subject("nobody"), epoch, NoResolver()).decision is EngineDecision.NOT_APPLICABLE
    integer_policy = _permit_for("q", "1").replace(Names.STRING, INTEGER).replace("string-equal", "integer-equal")
    integer_set = _set_of("root", "3.0:policy-combining-algorithm:deny-overrides", integer_policy + integer_policy.replace('PolicyId="q"', 'PolicyId="r"'))
    integers = Policies.compile([_row("root", True, integer_set)])
    request = _subject("x")
    values = request.categories[0].attributes[0].values
    values.clear()
    values.append(AttributeValue(INTEGER, "one"))
    response = integers.evaluate(request, epoch, NoResolver())
    assert response.decision is EngineDecision.INDETERMINATE
    assert response.status_code == "urn:oasis:names:tc:xacml:1.0:status:syntax-error"


def test_garbage_does_not_panic():
    documents = [
        "",
        "not xml",
        "<Policy/>",
        "<PolicySet PolicySetId='x' PolicyCombiningAlgId='nope'/>",
        "<!DOCTYPE x [<!ENTITY a 'b'>]><Policy/>",
        "<Apply>" * 100_000,
        "<Policy>" + "<a>" * 300 + "</a>" * 300 + "</Policy>",
    ]
    for document in documents:
        with pytest.raises(CompileException):
            Policies.compile([_row("x", True, document)])
    deep = (
        "<Policy " + NS + ' PolicyId="p" RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-overrides">'
        + '<Rule RuleId="r" Effect="Permit"><Condition>'
        + ('<Apply FunctionId="' + F + 'not">') * 150
        + '<AttributeValue DataType="http://www.w3.org/2001/XMLSchema#boolean">true</AttributeValue>'
        + "</Apply>" * 150
        + "</Condition></Rule></Policy>"
    )
    policies = Policies.compile([_row("p", True, deep)])
    epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
    assert policies.evaluate(_subject("x"), epoch, NoResolver()).decision is EngineDecision.PERMIT
    with pytest.raises(CompileException):
        Policies.compile([])
    odd = [
        ["integer", "170141183460469231731687303715884105727"],
        ["integer", "-170141183460469231731687303715884105728"],
        ["double", "NaN"],
        ["double", "-INF"],
        ["string", "\U0001F600\u0000"],
        ["dateTime", "999999999-12-31T24:59:60.999Z"],
        ["dateTime", "-999999999-01-01T00:00:00+99:99"],
        ["date", "0000-02-29"],
        ["dayTimeDuration", "P99999999999DT1S"],
        ["yearMonthDuration", "-P9999999999Y"],
        ["hexBinary", ""],
        ["base64Binary", "===="],
        ["anyURI", ""],
    ]
    functions = [
        ["1.0", "integer-add"], ["1.0", "integer-multiply"], ["1.0", "integer-subtract"],
        ["1.0", "integer-divide"], ["1.0", "integer-mod"], ["1.0", "integer-abs"],
        ["1.0", "double-divide"], ["1.0", "double-to-integer"], ["1.0", "round"],
        ["1.0", "string-regexp-match"], ["1.0", "n-of"], ["1.0", "x500Name-match"],
        ["1.0", "dateTime-less-than"], ["3.0", "string-substring"],
        ["3.0", "dateTime-add-dayTimeDuration"], ["3.0", "dateTime-subtract-yearMonthDuration"],
        ["3.0", "date-add-yearMonthDuration"], ["3.0", "any-of"], ["3.0", "map"],
        ["3.0", "string-concatenate"],
    ]
    body = []
    n = 0
    for function in functions:
        for value in odd:
            for k in range(4):
                value2 = odd[k]
                body.append(
                    '<Rule RuleId="' + str(n) + '" Effect="Permit"><Condition><Apply FunctionId="urn:oasis:names:tc:xacml:'
                    + function[0] + ":function:" + function[1] + '">'
                    + '<AttributeValue DataType="http://www.w3.org/2001/XMLSchema#' + value[0] + '">'
                    + value[1].replace("\u0000", "") + "</AttributeValue>"
                    + '<AttributeValue DataType="http://www.w3.org/2001/XMLSchema#' + value2[0] + '">'
                    + value2[1].replace("\u0000", "") + "</AttributeValue>"
                    + _designator(Names.ACCESS_SUBJECT, "subject-id", Names.STRING, False)
                    + "</Apply></Condition></Rule>"
                )
                n += 1
    wide = (
        "<Policy " + NS + ' PolicyId="p" RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:permit-unless-deny">'
        + "".join(body) + "</Policy>"
    )
    wide_policies = Policies.compile([_row("p", True, wide)])
    for when in (epoch, datetime.now(timezone.utc), -(1 << 40)):
        request = _subject("x")
        values = request.categories[0].attributes[0].values
        for value in odd:
            values.append(AttributeValue("http://www.w3.org/2001/XMLSchema#" + value[0], value[1]))
        response = wide_policies.evaluate(request, when, NoResolver())
        assert response.decision is EngineDecision.PERMIT
