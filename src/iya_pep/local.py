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
    """What local mode holds: the compiled policies and the catalogue, their
    tokens, the repository revision of the set (None from a server that
    sends none), and per document the copy held and its revision."""

    def __init__(self, policies: Policies, catalogue: Catalogue, policy_token: str, catalogue_token: str,
                 subject_designators: list[Designator], revision: int | None = None,
                 documents: dict[str, "HeldDocument"] | None = None) -> None:
        self.policies = policies
        self.catalogue = catalogue
        self.policy_token = policy_token
        self.catalogue_token = catalogue_token
        self.subject_designators = subject_designators
        self.revision = revision
        self.documents: dict[str, HeldDocument] = {} if documents is None else documents

    def with_revision(self, revision: int) -> "Held":
        return Held(self.policies, self.catalogue, self.policy_token, self.catalogue_token,
                    self.subject_designators, revision, self.documents)

    def with_catalogue(self, catalogue: Catalogue, catalogue_token: str) -> "Held":
        return Held(self.policies, catalogue, self.policy_token, catalogue_token,
                    self.subject_designators, self.revision, self.documents)


class HeldDocument:
    """One policy row as pulled, and the highest revision seen for it (None
    from a server that sends none)."""

    def __init__(self, row: PolicyDocument, revision: int | None) -> None:
        self.row = row
        self.revision = revision


class PolicyAnswer:
    """What the policy pull answered, before it is weighed against what is
    held. kind is "set" (a 200), "unchanged" (a 304) or "unavailable" (a
    503 temporarily_unavailable)."""

    def __init__(self, kind: str, asked_token: str | None) -> None:
        self.kind = kind
        self.asked_token = asked_token
        self.token = ""
        self.revision: int | None = None
        self.rows: list[tuple[str, PolicyDocument, int | None]] = []
        self.retry_after_s: int | None = None


class Fetched:
    """Both answers of one pull. catalogue is None when it did not change."""

    def __init__(self, policies: PolicyAnswer, catalogue: Catalogue | None, catalogue_token: str) -> None:
        self.policies = policies
        self.catalogue = catalogue
        self.catalogue_token = catalogue_token


class Pull:
    """The outcome of weighing a Fetched against one held set.

    held is what to install in place of that held set, or None to keep it.
    changed is true when the policies or the catalogue changed (a revision
    raised by a 304 alone is not a change). refused names an older or
    conflicting set that was discarded; retry_after_s is the delay a 503
    asked for (None: poll as usual), and unavailable says the pull was one.
    """

    def __init__(self, changed: bool, held: Held | None, refused: str | None = None,
                 unavailable: bool = False, retry_after_s: int | None = None) -> None:
        self.changed = changed
        self.held = held
        self.refused = refused
        self.unavailable = unavailable
        self.retry_after_s = retry_after_s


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


def fetch(credential, base: str, name: str, held: Held | None) -> Fetched:
    """Asks for the policies and the catalogue, conditionally on what is held.

    It installs nothing: settle() weighs the answers against the set held
    when the install happens, which may not be the one asked about.
    """
    policies_url = base + "/xacml/pep/policies?scope=bound-application&pep=" + _form(name)
    catalogue_url = base + "/xacml/pep/authzen-catalogue"
    asked = None if held is None else held.policy_token
    policies_answer = credential.call(Audience.PEP, "GET", policies_url, "application/json", _etag(asked), None)
    if policies_answer.status == 304 and held is not None:
        policies = PolicyAnswer("unchanged", asked)
        policies.revision = _revision_header(policies_answer)
    elif policies_answer.status == 200:
        json = policies_answer.json()
        if not is_object(json):
            raise PepException("policy", "the policy pull is not JSON")
        policies = PolicyAnswer("set", asked)
        sync = json.get("syncToken")
        policies.token = sync if is_text(sync) else _unquote(policies_answer.etag)
        policies.rows = _rows(json)
        policies.revision = _revision_of(json.get("revision"))
        if policies.revision is None:
            policies.revision = _revision_header(policies_answer)
    elif policies_answer.status == 503 and _error_of(policies_answer) == "temporarily_unavailable":
        # The repository changed and its revision is still being assigned:
        # nothing is wrong with what is held. Keep it and ask again soon.
        policies = PolicyAnswer("unavailable", asked)
        policies.retry_after_s = _retry_after(policies_answer)
        return Fetched(policies, None, "")
    else:
        raise _refusal("the policy pull", policies_answer)

    catalogue_answer = credential.call(
        Audience.PEP, "GET", catalogue_url, "application/json",
        _etag(None if held is None else held.catalogue_token), None,
    )
    catalogue = None
    catalogue_token = ""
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
    return Fetched(policies, catalogue, catalogue_token)


def settle(fetched: Fetched, held: Held | None) -> Pull:
    """Weighs a pull's answers against one held set: what to install, if
    anything. Pure, so a caller can weigh again against a newer held set.

    The rules (the repository revision, iya-sts #2352): a set whose revision
    is lower than the one held is discarded, and so is one at the same
    revision under another token; a 304's Policy-Revision raises the held
    revision and never lowers it; each document keeps the copy with the
    highest revision seen. A server that sends no revision is followed by
    its token alone, as before revisions, and never lowers the one held.
    """
    answer = fetched.policies
    if answer.kind == "unavailable":
        return Pull(False, None, unavailable=True, retry_after_s=answer.retry_after_s)
    if held is None and (answer.kind != "set" or fetched.catalogue is None):
        raise PepException("policy", "the first pull did not answer a policy set and a catalogue")

    refused = None
    policies_held = held
    changed = False
    if answer.kind == "set":
        held_revision = None if held is None else held.revision
        if held is not None and held_revision is not None and answer.revision is not None \
                and answer.revision < held_revision:
            refused = ("an older policy set (revision " + str(answer.revision) + ", below the "
                       + str(held_revision) + " held) was discarded")
        elif held is not None and held_revision is not None and answer.revision == held_revision \
                and answer.token != held.policy_token:
            refused = ("a policy set at the held revision " + str(held_revision)
                       + " under another token was discarded")
        elif held is not None and answer.revision is not None and answer.revision == held_revision \
                and answer.token == held.policy_token:
            pass
        else:
            policies_held = _install(answer, held)
            changed = True
    elif answer.kind == "unchanged" and held is not None and answer.revision is not None \
            and answer.asked_token == held.policy_token \
            and (held.revision is None or answer.revision > held.revision):
        # A 304 about the token held: the set did not move, and the
        # repository is at this revision now. One about a token no longer
        # held says nothing about the set that is.
        policies_held = held.with_revision(answer.revision)

    out = policies_held
    if fetched.catalogue is not None:
        out = out.with_catalogue(fetched.catalogue, fetched.catalogue_token or "")
        changed = True
    if out is held:
        return Pull(False, None, refused)
    return Pull(changed, out, refused)


def _install(answer: PolicyAnswer, held: Held | None) -> Held:
    documents: dict[str, HeldDocument] = {}
    rows: list[PolicyDocument] = []
    for key, row, revision in answer.rows:
        before = None if held is None else held.documents.get(key)
        kept = row
        highest = revision
        if before is not None and before.revision is not None:
            if revision is not None and revision < before.revision:
                # An older copy of this document: keep the newer one held,
                # with the root flag this set gives it.
                kept = PolicyDocument(before.row.policy_id, before.row.kind, before.row.version, row.is_root,
                                      before.row.document)
            if revision is None or revision < before.revision:
                highest = before.revision
        documents[key] = HeldDocument(kept, highest)
        rows.append(kept)
    try:
        compiled = Policies.compile(rows)
    except CompileException as error:
        raise PepException("policy", "the pulled set does not compile: " + str(error)) from None
    held_revision = None if held is None else held.revision
    revision = answer.revision
    if revision is None or (held_revision is not None and held_revision > revision):
        revision = held_revision
    catalogue = None if held is None else held.catalogue
    catalogue_token = "" if held is None else held.catalogue_token
    return Held(compiled, catalogue, answer.token or "", catalogue_token,
                compiled.designators(Names.ACCESS_SUBJECT), revision, documents)


def pull(credential, base: str, name: str, held: Held | None) -> Pull:
    """fetch() and settle() against the same held set."""
    return settle(fetch(credential, base, name, held), held)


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


def _rows(json: dict) -> list[tuple[str, PolicyDocument, int | None]]:
    listed = json.get("policies")
    if not is_array(listed):
        raise PepException("policy", "the policy pull has no policies array")
    rows = []
    for row in listed:
        document = PolicyDocument(
            _text(row, "policyId"),
            _text(row, "kind"),
            _text(row, "version"),
            is_object(row) and is_bool(row.get("isRoot")) and row.get("isRoot") is True,
            _text(row, "document"),
        )
        key = _text(row, "name") or document.policy_id
        rows.append((key, document, _revision_of(row.get("revision")) if is_object(row) else None))
    roots = sum(1 for _, row, _ in rows if row.is_root)
    if roots != 1:
        note = _text(json, "rootNote")
        raise PepException("policy", ("the pulled set has no single root policy " + note).rstrip())
    return rows


_MAX_REVISION = 2**53 - 1
_MAX_RETRY_AFTER_S = 86_400


def _revision_of(value) -> int | None:
    """A revision: a non-negative integer of at most 2^53 - 1. Anything else
    is no revision, as from a server that sends none."""
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    if value < 0 or value > _MAX_REVISION:
        return None
    return value


def _revision_header(answer) -> int | None:
    text = answer.header("Policy-Revision") if hasattr(answer, "header") else None
    if text is None:
        return None
    text = text.strip()
    if not text.isdigit() or not text.isascii() or len(text) > 16:
        return None
    return _revision_of(int(text))


def _retry_after(answer) -> int | None:
    """Retry-After in seconds; an HTTP date or anything unreadable is None."""
    text = answer.header("Retry-After") if hasattr(answer, "header") else None
    if text is None:
        return None
    text = text.strip()
    if not text.isdigit() or not text.isascii() or len(text) > 9:
        return None
    return min(int(text), _MAX_RETRY_AFTER_S)


def _error_of(answer) -> str:
    try:
        json = answer.json()
    except Exception:
        return ""
    if is_object(json) and is_text(json.get("error")):
        return json.get("error")
    return ""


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
