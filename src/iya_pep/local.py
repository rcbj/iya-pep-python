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

# How many answers in a row must agree on the same LOWER revision and the same
# sync token before local mode believes the service went back (a database
# restore, or a memory-store server restarting its numbering) and installs
# that set. Pulls are serialised, so a node lagging behind another can leave
# at most one stale answer between newer ones; three in a row that agree are
# the service itself, and the held set would otherwise be enforced forever.
RESTORE_AGREEMENTS = 3


class Regression:
    """Consecutive answers that went back: the lower revision they agree on,
    the sync token they carry, and how many in a row have said so."""

    def __init__(self, revision: int | None, token: str, count: int) -> None:
        self.revision = revision
        self.token = token
        self.count = count

    def agrees(self, revision: int | None, token: str) -> bool:
        return self.revision == revision and self.token == token


class Held:
    """What local mode holds: the compiled policies and the catalogue, their
    tokens, the repository revision of the set (None from a server that
    sends none), per document the copy held and its revision, and the run of
    answers that went back below it (None when the last answer did not).

    The run lives here, on the set it is weighed against, so that counting
    it and adopting a lowered revision happen in the same compare-and-set
    as every other install."""

    def __init__(self, policies: Policies, catalogue: Catalogue, policy_token: str, catalogue_token: str,
                 subject_designators: list[Designator], revision: int | None = None,
                 documents: dict[str, "HeldDocument"] | None = None,
                 regression: Regression | None = None) -> None:
        self.policies = policies
        self.catalogue = catalogue
        self.policy_token = policy_token
        self.catalogue_token = catalogue_token
        self.subject_designators = subject_designators
        self.revision = revision
        self.documents: dict[str, HeldDocument] = {} if documents is None else documents
        self.regression = regression

    def with_revision(self, revision: int) -> "Held":
        return Held(self.policies, self.catalogue, self.policy_token, self.catalogue_token,
                    self.subject_designators, revision, self.documents)

    def with_regression(self, regression: Regression | None) -> "Held":
        return Held(self.policies, self.catalogue, self.policy_token, self.catalogue_token,
                    self.subject_designators, self.revision, self.documents, regression)

    def lowered_to(self, revision: int) -> "Held":
        """The same set at a lowered repository revision. The documents'
        revisions came from the numbering the service left, so they are
        forgotten rather than compared with the new one; the next set
        names them again."""
        documents = {key: HeldDocument(document.row, None) for key, document in self.documents.items()}
        return Held(self.policies, self.catalogue, self.policy_token, self.catalogue_token,
                    self.subject_designators, revision, documents)

    def with_catalogue(self, catalogue: Catalogue, catalogue_token: str) -> "Held":
        return Held(self.policies, catalogue, self.policy_token, catalogue_token,
                    self.subject_designators, self.revision, self.documents, self.regression)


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
    raised by a 304 alone is not a change). refused names an older set
    that was discarded, and refusal_started says it is the first of a run
    that agree (the one to log); adopted names a lowered revision taken
    after RESTORE_AGREEMENTS of them. retry_after_s is the delay a 503
    asked for (None: poll as usual), and unavailable says the pull was one.
    """

    def __init__(self, changed: bool, held: Held | None, refused: str | None = None,
                 unavailable: bool = False, retry_after_s: int | None = None,
                 refusal_started: bool = False, adopted: str | None = None) -> None:
        self.changed = changed
        self.held = held
        self.refused = refused
        self.unavailable = unavailable
        self.retry_after_s = retry_after_s
        self.refusal_started = refusal_started
        self.adopted = adopted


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
    is lower than the one held is discarded. One at the same revision under
    another token is installed and its token adopted: the service moves the
    token without a new revision for a change that alters no decision (a
    description, an orphan mark), and refusing it would strand the PEP on a
    stale token. A 304's Policy-Revision raises the held
    revision; each document keeps the copy with the
    highest revision seen. A server that sends no revision is followed by
    its token alone, as before revisions, and never lowers the one held.

    The service's revision can go DOWN for real: a database restored from a
    backup rolls the counter back with the policies, and a memory-store
    server starts numbering again when it restarts. So:

    - a full pull (one that sent no sync token) is authoritative: what it
      answers is installed whatever its revision, and its revisions replace
      the held ones;
    - RESTORE_AGREEMENTS answers in a row that go back to the same revision
      under the same token are the service, not a lagging node: the last of
      them is installed as a full pull is, or, for a 304, the held revision
      is lowered to it. Any other answer ends the run.
    """
    answer = fetched.policies
    if answer.kind == "unavailable":
        return Pull(False, None, unavailable=True, retry_after_s=answer.retry_after_s)
    if held is None and (answer.kind != "set" or fetched.catalogue is None):
        raise PepException("policy", "the first pull did not answer a policy set and a catalogue")

    refused = None
    refusal_started = False
    adopted = None
    policies_held = held
    changed = False
    if answer.kind == "set" and (held is None or answer.asked_token is None):
        # A full pull: nothing was asked about, so nothing is compared.
        policies_held = _install(answer, held, authoritative=True)
        changed = True
    elif answer.kind == "set":
        went_back = _went_back(answer, held)
        if went_back is not None:
            run = _run(held, answer.revision, answer.token)
            if run.count >= RESTORE_AGREEMENTS:
                policies_held = _install(answer, held, authoritative=True)
                changed = True
                adopted = ("the service went back to policy revision " + _shown(answer.revision)
                           + " (from " + _shown(held.revision) + "), answered " + str(run.count)
                           + " times in a row; its set is installed")
            else:
                refused = went_back
                refusal_started = run.count == 1
                if answer.revision is not None and held.revision is not None:
                    policies_held = held.with_regression(run)
                else:
                    # A server sending per-document revisions only: the set
                    # is taken with the newer copies held, and the held sync
                    # token is kept so the next pull asks the same question
                    # and the run can reach its count.
                    policies_held = _install(answer, held, authoritative=False, keep_token=True)
                    policies_held.regression = run
                    changed = True
        elif answer.revision is not None and answer.revision == held.revision \
                and answer.token == held.policy_token:
            policies_held = held if held.regression is None else held.with_regression(None)
        else:
            policies_held = _install(answer, held, authoritative=False)
            changed = True
    elif answer.kind == "unchanged" and held is not None and answer.asked_token == held.policy_token:
        # A 304 about the token held: the set did not move. One about a
        # token no longer held says nothing about the set that is.
        if answer.revision is not None and held.revision is not None and answer.revision < held.revision:
            run = _run(held, answer.revision, answer.asked_token or "")
            if run.count >= RESTORE_AGREEMENTS:
                policies_held = held.lowered_to(answer.revision)
                adopted = ("the service went back to policy revision " + str(answer.revision)
                           + " (from " + str(held.revision) + ") with the set unchanged, answered "
                           + str(run.count) + " times in a row; the held revision is lowered")
            else:
                refused = ("a 304 at policy revision " + str(answer.revision) + ", below the "
                           + str(held.revision) + " held, was not followed")
                refusal_started = run.count == 1
                policies_held = held.with_regression(run)
        elif answer.revision is not None and (held.revision is None or answer.revision > held.revision):
            policies_held = held.with_revision(answer.revision)
        elif held.regression is not None:
            policies_held = held.with_regression(None)

    out = policies_held
    if fetched.catalogue is not None:
        out = out.with_catalogue(fetched.catalogue, fetched.catalogue_token or "")
        changed = True
    if out is held:
        return Pull(False, None, refused, refusal_started=refusal_started, adopted=adopted)
    return Pull(changed, out, refused, refusal_started=refusal_started, adopted=adopted)


def _went_back(answer: PolicyAnswer, held: Held) -> str | None:
    """Why a set is older than the one held, or None when it is not: its
    revision is lower, or, from a server that numbers only the documents,
    a document comes at a lower revision than the copy held."""
    if answer.revision is not None and held.revision is not None:
        if answer.revision < held.revision:
            return ("an older policy set (revision " + str(answer.revision) + ", below the "
                    + str(held.revision) + " held) was discarded")
        return None
    if answer.revision is not None:
        return None
    for key, _row, revision in answer.rows:
        before = held.documents.get(key)
        if before is not None and before.revision is not None and revision is not None \
                and revision < before.revision:
            return ("an older copy of policy " + key + " (revision " + str(revision) + ", below the "
                    + str(before.revision) + " held) was not taken")
    return None


def _run(held: Held, revision: int | None, token: str) -> Regression:
    """The run of answers that went back, with this one counted."""
    before = held.regression
    if before is not None and before.agrees(revision, token):
        return Regression(revision, token, before.count + 1)
    return Regression(revision, token, 1)


def _shown(revision: int | None) -> str:
    return "none" if revision is None else str(revision)


def _install(answer: PolicyAnswer, held: Held | None, authoritative: bool, keep_token: bool = False) -> Held:
    """The set to hold after this answer. Authoritative (a full pull, or a
    run that went back), it is the server's set at the server's revisions;
    otherwise each document keeps the copy with the higher revision and the
    repository revision never goes down. keep_token keeps the held sync
    token, so the next pull asks again."""
    documents: dict[str, HeldDocument] = {}
    rows: list[PolicyDocument] = []
    for key, row, revision in answer.rows:
        before = None if held is None or authoritative else held.documents.get(key)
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
    if not authoritative and (revision is None or (held_revision is not None and held_revision > revision)):
        revision = held_revision
    catalogue = None if held is None else held.catalogue
    catalogue_token = "" if held is None else held.catalogue_token
    token = held.policy_token if keep_token and held is not None else (answer.token or "")
    return Held(compiled, catalogue, token, catalogue_token,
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
