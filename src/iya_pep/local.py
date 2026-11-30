# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""local mode: the bound application's policies, pulled, compiled, and decided in process."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from datetime import datetime
from urllib.parse import quote

from iya_pep.authzen import Catalogue, Outcome, Refusal, Trusted, map_evaluation, outcome
from iya_pep.bodies import advice_from, obligation_from
from iya_pep.credential import Audience
from iya_pep.decision import Decision
from iya_pep.engine.model import (
    AttributeValue,
    CompileException,
    Designator,
    Names,
    PolicyDocument,
    Request,
    Resolver,
)
from iya_pep.engine.policies import Policies
from iya_pep.errors import PepException
from iya_pep.http import Body, Field
from iya_pep.jsonutil import is_array, is_bool, is_object, is_text
from iya_pep.obligation import Obligation

PIP_NS = "urn:sts:xacml:pip:1.0"
XACML_NS = "urn:oasis:names:tc:xacml:3.0:core:schema:wd-17"
_SUBJECT_ID = "urn:oasis:names:tc:xacml:1.0:subject:subject-id"
_SUBJECT_KIND = "urn:sts:xacml:subject-kind"
MAX_DESIGNATORS = 50


class Held:
    def __init__(self, policies: Policies, catalogue: Catalogue, policy_token: str, catalogue_token: str,
                 subject_designators: list[Designator]) -> None:
        self.policies = policies
        self.catalogue = catalogue
        self.policy_token = policy_token
        self.catalogue_token = catalogue_token
        self.subject_designators = subject_designators


class Pull:
    def __init__(self, changed: bool, held: Held | None) -> None:
        self.changed = changed
        self.held = held


class Made:
    def __init__(self, decision: Decision, result: Outcome | None) -> None:
        self.decision = decision
        self.outcome = result


class PipAnswers(Resolver):
    def __init__(self) -> None:
        self.answers: dict[str, list[AttributeValue]] = {}

    def resolve(self, designator: Designator) -> list[AttributeValue] | None:
        found = self.answers.get(_key(designator.category, designator.attribute_id, designator.data_type))
        return None if found is None else list(found)


def pull(credential, base: str, name: str, held: Held | None) -> Pull:
    policies_url = base + "/xacml/pep/policies?scope=bound-application&pep=" + _form(name)
    catalogue_url = base + "/xacml/pep/authzen-catalogue"
    policies_answer = credential.call(
        Audience.PEP, "GET", policies_url, "application/json", _etag(None if held is None else held.policy_token), None
    )
    policy_rows = None
    policy_token = None
    if policies_answer.status == 304 and held is not None:
        policy_rows = None
    elif policies_answer.status == 200:
        json = policies_answer.json()
        if not is_object(json):
            raise PepException("policy", "the policy pull is not JSON")
        sync = json.get("syncToken")
        policy_token = sync if is_text(sync) else _unquote(policies_answer.etag)
        policy_rows = _rows(json)
    else:
        raise _refusal("the policy pull", policies_answer)

    catalogue_answer = credential.call(
        Audience.PEP, "GET", catalogue_url, "application/json",
        _etag(None if held is None else held.catalogue_token), None,
    )
    catalogue = None
    catalogue_token = None
    if catalogue_answer.status == 304 and held is not None:
        catalogue = None
    elif catalogue_answer.status == 200:
        json = catalogue_answer.json()
        if not is_object(json):
            raise PepException("policy", "the catalogue pull is not JSON")
        sync = json.get("syncToken")
        catalogue_token = sync if is_text(sync) else _unquote(catalogue_answer.etag)
        try:
            catalogue = Catalogue.from_pull(json)
        except Refusal as refusal:
            raise PepException("policy", "the catalogue was refused: " + refusal.code + " " + refusal.message) from None
    else:
        raise _refusal("the catalogue pull", catalogue_answer)

    if policy_rows is None and catalogue is None:
        return Pull(False, None)
    if policy_rows is not None:
        try:
            compiled = Policies.compile(policy_rows)
        except CompileException as error:
            raise PepException("policy", "the pulled set does not compile: " + str(error)) from None
        kept_policy_token = policy_token or ""
    else:
        compiled = held.policies
        kept_policy_token = held.policy_token
    if catalogue is not None:
        kept_catalogue = catalogue
        kept_catalogue_token = catalogue_token or ""
    else:
        kept_catalogue = held.catalogue
        kept_catalogue_token = held.catalogue_token
    return Pull(True, Held(compiled, kept_catalogue, kept_policy_token, kept_catalogue_token,
                           compiled.designators(Names.ACCESS_SUBJECT)))


def decide(credential, base: str, held: Held, body, trusted: Trusted, subject_id: str | None,
           application_subject: bool, now: datetime) -> Made:
    try:
        mapped = map_evaluation(body, held.catalogue, trusted)
    except Refusal as refusal:
        return Made(Decision.deny("the evaluation was refused (" + refusal.code + "): " + refusal.message), None)
    pip = _resolve_subject(credential, base, held, mapped.request, subject_id, application_subject)
    response = held.policies.evaluate(mapped.request, now, pip)
    result = outcome(response, mapped.supported_obligations, held.catalogue.obligations_profile)
    if result.fault:
        decision = Decision.unavailable(result.why)
    elif result.decision:
        obligations = []
        for handed in result.handed:
            obligation = obligation_from(handed.obligation)
            if obligation is not None:
                obligations.append(obligation)
        advice = []
        if response.advice:
            for item in response.advice:
                advice.append(_advice_of(item))
        decision = Decision.permit(obligations, advice)
    else:
        decision = Decision.deny(result.why)
    return Made(decision, result)


def pip_query(subject_id: str | None, application_subject: bool, designators: list[Designator] | None) -> str:
    out = []
    out.append('<?xml version="1.0" encoding="UTF-8"?>\n')
    out.append('<PIPRequest xmlns="' + PIP_NS + '">\n')
    out.append('  <Request xmlns="' + XACML_NS + '" CombinedDecision="false" ReturnPolicyIdList="false">\n')
    out.append('    <Attributes Category="' + Names.ACCESS_SUBJECT + '">\n')
    out.append('      <Attribute AttributeId="' + _SUBJECT_ID + '" IncludeInResult="true">\n')
    out.append('        <AttributeValue DataType="' + Names.STRING + '">' + _escape(subject_id) + "</AttributeValue>\n")
    out.append("      </Attribute>\n")
    if application_subject:
        out.append('      <Attribute AttributeId="' + _SUBJECT_KIND + '" IncludeInResult="false">\n')
        out.append('        <AttributeValue DataType="' + Names.STRING + '">application</AttributeValue>\n')
        out.append("      </Attribute>\n")
    out.append("    </Attributes>\n  </Request>\n")
    if designators:
        for designator in designators:
            out.append('  <AttributeDesignator xmlns="' + XACML_NS + '" Category="' + _escape(designator.category)
                       + '" AttributeId="' + _escape(designator.attribute_id) + '" DataType="'
                       + _escape(designator.data_type) + '" MustBePresent="false"/>\n')
    out.append("</PIPRequest>\n")
    return "".join(out)


def read_pip_answer(text: str | None) -> PipAnswers:
    out = PipAnswers()
    if text is None or "<!DOCTYPE" in text.upper():
        return out
    try:
        root = ET.fromstring(text.encode("utf-8"))
    except ET.ParseError:
        return out
    if _local(root.tag) != "PIPResponse":
        return out
    for attributes in _descendants(root, "Attributes"):
        category = attributes.get("Category") or ""
        for attribute in _children(attributes, "Attribute"):
            attribute_id = attribute.get("AttributeId") or ""
            for value in _children(attribute, "AttributeValue"):
                data_type = value.get("DataType") if value.get("DataType") is not None else Names.STRING
                lexical = "".join(value.itertext()).strip()
                out.answers.setdefault(_key(category, attribute_id, data_type), []).append(AttributeValue(data_type, lexical))
    return out


def _resolve_subject(credential, base: str, held: Held, request: Request, subject_id: str | None,
                     application_subject: bool) -> PipAnswers:
    carried = []
    for category in request.categories:
        if category.category != Names.ACCESS_SUBJECT:
            continue
        for attribute in category.attributes:
            carried.append(category.category + "\n" + attribute.attribute_id)
    wanted = []
    for designator in held.subject_designators:
        if len(wanted) >= MAX_DESIGNATORS:
            break
        if designator.category + "\n" + designator.attribute_id not in carried:
            wanted.append(designator)
    if not wanted or not subject_id:
        return PipAnswers()
    query = pip_query(subject_id, application_subject, wanted)
    try:
        answer = credential.call(Audience.PEP, "POST", base + "/xacml/pip", "application/xml", [], Body.xml(query))
        if answer.status == 200:
            return read_pip_answer(answer.body)
    except PepException:
        return PipAnswers()
    return PipAnswers()


def _advice_of(advice) -> Obligation:
    properties: dict = {}
    if advice.assignments:
        for assignment in advice.assignments:
            existing = properties.get(assignment.attribute_id)
            if existing is None:
                properties[assignment.attribute_id] = assignment.value
            elif is_array(existing):
                existing.append(assignment.value)
            else:
                properties[assignment.attribute_id] = [existing, assignment.value]
    obligation_id = "" if advice.id is None else advice.id
    return Obligation(obligation_id, obligation_id, properties)


def _rows(json: dict) -> list[PolicyDocument]:
    listed = json.get("policies")
    if not is_array(listed):
        raise PepException("policy", "the policy pull has no policies array")
    rows = []
    for row in listed:
        rows.append(PolicyDocument(
            _text(row, "policyId"),
            _text(row, "kind"),
            _text(row, "version"),
            is_object(row) and is_bool(row.get("isRoot")) and row.get("isRoot") is True,
            _text(row, "document"),
        ))
    roots = sum(1 for row in rows if row.is_root)
    if roots != 1:
        note = _text(json, "rootNote")
        raise PepException("policy", ("the pulled set has no single root policy " + note).rstrip())
    return rows


def _refusal(what: str, answer) -> PepException:
    json = answer.json()
    error = ""
    description = ""
    if is_object(json):
        if is_text(json.get("error")):
            error = json.get("error")
        if is_text(json.get("error_description")):
            description = json.get("error_description")
    return PepException("refused", (what + " answered " + str(answer.status) + " " + error + " " + description).rstrip())


def _etag(token: str | None) -> list[Field]:
    if not token:
        return []
    return [Field("If-None-Match", '"' + token + '"')]


def _unquote(etag: str | None) -> str:
    if etag is None:
        return ""
    text = etag.strip()
    if text.startswith("W/"):
        text = text[2:].strip()
    while text.startswith('"'):
        text = text[1:]
    while text.endswith('"'):
        text = text[:-1]
    return text


def _text(node, field: str) -> str:
    if not is_object(node):
        return ""
    value = node.get(field)
    return value if is_text(value) else ""


def _form(name: str | None) -> str:
    return quote("" if name is None else name, safe="*-._").replace("~", "%7E")


def _escape(text: str | None) -> str:
    if text is None:
        return ""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def _key(category: str, attribute_id: str, data_type: str) -> str:
    return category + "\n" + attribute_id + "\n" + data_type


def _local(tag: str) -> str:
    if tag.startswith("{"):
        return tag.split("}", 1)[1]
    return tag


def _children(parent, name: str) -> list:
    return [child for child in list(parent) if _local(child.tag) == name]


def _descendants(root, name: str) -> list:
    found = []

    def walk(node) -> None:
        for child in list(node):
            if _local(child.tag) == name:
                found.append(child)
            walk(child)

    walk(root)
    return found
