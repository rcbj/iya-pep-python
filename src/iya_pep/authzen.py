# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""An AuthZEN evaluation as an XACML request, and the decision back."""

from __future__ import annotations

import re

from iya_pep.engine.model import (
    Attribute,
    AttributeValue,
    Category,
    EngineDecision,
    EngineResponse,
    Names,
    Obligation as EngineObligation,
    Request,
)
from iya_pep.engine import values as V
from iya_pep.jsonutil import is_array, is_bool, is_integral, is_number, is_object, is_text, loads

RECIPIENT_SUBJECT = "urn:oasis:names:tc:xacml:1.0:subject-category:recipient-subject"
INTERMEDIARY_SUBJECT = "urn:oasis:names:tc:xacml:1.0:subject-category:intermediary-subject"
CODEBASE = "urn:oasis:names:tc:xacml:1.0:subject-category:codebase"
REQUESTING_MACHINE = "urn:oasis:names:tc:xacml:1.0:subject-category:requesting-machine"
SUBJECT_ID = "urn:oasis:names:tc:xacml:1.0:subject:subject-id"
RESOURCE_ID = "urn:oasis:names:tc:xacml:1.0:resource:resource-id"
ACTION_ID = "urn:oasis:names:tc:xacml:1.0:action:action-id"
CURRENT_TIME = "urn:oasis:names:tc:xacml:1.0:environment:current-time"
CURRENT_DATE = "urn:oasis:names:tc:xacml:1.0:environment:current-date"
CURRENT_DATETIME = "urn:oasis:names:tc:xacml:1.0:environment:current-dateTime"
BOOLEAN = "http://www.w3.org/2001/XMLSchema#boolean"
INTEGER = "http://www.w3.org/2001/XMLSchema#integer"
DOUBLE = "http://www.w3.org/2001/XMLSchema#double"
TIME = "http://www.w3.org/2001/XMLSchema#time"
DATE = "http://www.w3.org/2001/XMLSchema#date"
DATETIME = "http://www.w3.org/2001/XMLSchema#dateTime"
DAYTIME_DURATION = "http://www.w3.org/2001/XMLSchema#dayTimeDuration"
YEARMONTH_DURATION = "http://www.w3.org/2001/XMLSchema#yearMonthDuration"
ANYURI = "http://www.w3.org/2001/XMLSchema#anyURI"
HEXBINARY = "http://www.w3.org/2001/XMLSchema#hexBinary"
BASE64BINARY = "http://www.w3.org/2001/XMLSchema#base64Binary"
RFC822NAME = "urn:oasis:names:tc:xacml:1.0:data-type:rfc822Name"
X500NAME = "urn:oasis:names:tc:xacml:1.0:data-type:x500Name"
DNSNAME = "urn:oasis:names:tc:xacml:2.0:data-type:dnsName"
IPADDRESS = "urn:oasis:names:tc:xacml:2.0:data-type:ipAddress"
PROTOCOL = "urn:sts:xacml:protocol"
REALM = "urn:sts:xacml:realm"
AUTHZEN_SUBJECT_TYPE = "urn:sts:xacml:authzen:subject-type"
AUTHZEN_RESOURCE_TYPE = "urn:sts:xacml:authzen:resource-type"
AUTHZEN_CALLER = "urn:sts:xacml:authzen:caller"
AUTHZEN_APPLICATION = "urn:sts:xacml:authzen:application"
AUTHZEN_SUPPLIED = "urn:sts:xacml:authzen:supplied"

_OBJECTS = (
    ("subject", Names.ACCESS_SUBJECT),
    ("resource", Names.RESOURCE),
    ("action", Names.ACTION),
    ("context", Names.ENVIRONMENT),
)
_ROW_MEMBERS = ("object", "property", "attributeId", "category", "dataType", "multiplicity", "description")
_CATEGORIES = (
    ("access-subject", Names.ACCESS_SUBJECT),
    ("recipient-subject", RECIPIENT_SUBJECT),
    ("intermediary-subject", INTERMEDIARY_SUBJECT),
    ("codebase", CODEBASE),
    ("requesting-machine", REQUESTING_MACHINE),
    ("resource", Names.RESOURCE),
    ("action", Names.ACTION),
    ("environment", Names.ENVIRONMENT),
)
_DATATYPES = (
    ("string", Names.STRING),
    ("boolean", BOOLEAN),
    ("integer", INTEGER),
    ("double", DOUBLE),
    ("time", TIME),
    ("date", DATE),
    ("dateTime", DATETIME),
    ("dayTimeDuration", DAYTIME_DURATION),
    ("yearMonthDuration", YEARMONTH_DURATION),
    ("anyURI", ANYURI),
    ("hexBinary", HEXBINARY),
    ("base64Binary", BASE64BINARY),
    ("rfc822Name", RFC822NAME),
    ("x500Name", X500NAME),
    ("dnsName", DNSNAME),
    ("ipAddress", IPADDRESS),
)
_SUBJECT_CATEGORIES = (Names.ACCESS_SUBJECT, RECIPIENT_SUBJECT, INTERMEDIARY_SUBJECT, CODEBASE, REQUESTING_MACHINE)
_ADAPTER_IDS = (SUBJECT_ID, RESOURCE_ID, ACTION_ID, CURRENT_TIME, CURRENT_DATE, CURRENT_DATETIME)
_ADAPTER_CONTEXT = ("supported_obligations", "approval", "application")
_BINDING_CONTEXT = (
    "client_id", "acr", "amr", "auth_time", "cnf", "jti", "subject_token_type",
    "actor_token_type", "subject_token", "act", "may_act",
)
_ENTITIES = (("subject", "type", "id"), ("action", "name"), ("resource", "type", "id"))
_RESERVED = "urn:sts:xacml:"
_MAX_PATH_DEPTH = 6
_MAX_ATTRIBUTE_ID = 512
_MAX_TEXT = 1024
_MAX_VALUE = 8192
_MAX_BAG = 256
_MAX_NESTING = 8
_MAX_SAFE = 9_007_199_254_740_991
_LOG = "urn:sts:xacml:obligation:log"
_MISSING = "urn:oasis:names:tc:xacml:1.0:status:missing-attribute"
_OBLIGATION_PREFIX = "urn:sts:xacml:authzen:obligation:"
_LONG_MAX = 9_223_372_036_854_775_807
_BARE = re.compile(r"^[A-Za-z][A-Za-z0-9;-]*$")
_PATH = re.compile(r"^[A-Za-z0-9_$@:\-]{1,64}$")
_INTEGER_LEX = re.compile(r"^[+-]?[0-9]+$")
_DOUBLE_LEX = re.compile(r"^[+-]?([0-9]+(\.[0-9]*)?|\.[0-9]+)([eE][+-]?[0-9]+)?$")
_DATE_LEX = re.compile(r"^(-?[0-9]{4,})-([0-9]{2})-([0-9]{2})(?:Z|[+-][0-9]{2}:[0-9]{2})?$")
_TIME_LEX = re.compile(r"^([0-9]{2}):([0-9]{2}):([0-9]{2}(?:\.[0-9]+)?)(?:Z|[+-][0-9]{2}:[0-9]{2})?$")
_DATETIME_LEX = re.compile(r"^(-?[0-9]{4,})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2}(?:\.[0-9]+)?)(?:Z|[+-][0-9]{2}:[0-9]{2})?$")
_YEAR_MONTH = re.compile(r"^-?P(?:([0-9]+)Y)?(?:([0-9]+)M)?$")
_DAY_TIME = re.compile(r"^-?P(?:([0-9]+)D)?(?:T(?:([0-9]+)H)?(?:([0-9]+)M)?(?:([0-9]+(?:\.[0-9]+)?)S)?)?$")


class Refusal(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(code + ": " + message)
        self.status = status
        self.code = code
        self.message = message


class Row:
    def __init__(self, object_name: str, property_path: str, attribute_id: str, category: str, data_type: str, bag: bool) -> None:
        self.object = object_name
        self.property = property_path
        self.attribute_id = attribute_id
        self.category = category
        self.data_type = data_type
        self.bag = bag

    @staticmethod
    def read(value) -> "Row":
        return read_row(value)


class Catalogue:
    def __init__(self, rows: list[Row] | None = None, obligations_profile: bool = False, fga_applications: list[str] | None = None) -> None:
        self.rows = [] if rows is None else rows
        self.obligations_profile = obligations_profile
        self.fga_applications = [] if fga_applications is None else fga_applications

    @staticmethod
    def from_pull(body) -> "Catalogue":
        if not is_object(body) or not is_array(body.get("rows")):
            raise Refusal(500, "STS-AUTHZEN-0010", "The catalogue pull's answer is not an AuthZEN catalogue: it has no rows array.")
        rows: list[Row] = []
        for value in body["rows"]:
            try:
                row = Row.read(value)
            except Refusal:
                continue
            if any(held.object == row.object and held.property == row.property for held in rows):
                continue
            rows.append(row)
        settings = body.get("settings") if is_object(body.get("settings")) else {}
        profile = settings.get("obligationsProfile")
        obligations = profile is True
        fga = []
        applications = body.get("fgaApplications")
        if is_array(applications):
            fga = [item for item in applications if is_text(item)]
        return Catalogue(rows, obligations, fga)


class Trusted:
    def __init__(self, realm: str | None = "", caller: str | None = "", application: str | None = "", fga: bool = False) -> None:
        self.realm = "" if realm is None else realm
        self.caller = "" if caller is None else caller
        self.application = "" if application is None else application
        self.fga = fga


class Mapped:
    def __init__(self, request: Request, supported_obligations: list[str] | None) -> None:
        self.request = request
        self.supported_obligations = supported_obligations


class Handed:
    def __init__(self, kind: str, obligation: dict) -> None:
        self.kind = kind
        self.obligation = obligation


class Outcome:
    def __init__(self, decision: bool, fault: bool, xacml_decision: EngineDecision, why: str,
                 discharged: list[str], undischargeable: list[str], handed: list[Handed], problems: list[str] | None) -> None:
        self.decision = decision
        self.fault = fault
        self.xacml_decision = xacml_decision
        self.why = why
        self.discharged = discharged
        self.undischargeable = undischargeable
        self.handed = handed
        self.obligation_problems = [] if problems is None else problems


def map_evaluation(body, catalogue: Catalogue, trusted: Trusted) -> Mapped:
    reading = _read_evaluation(body, catalogue.rows)
    if reading.application and reading.application != trusted.application:
        raise Refusal(403, "STS-AUTHZEN-0025", 'context.application "' + _clip(reading.application, 120) + '" is not an application this PEP may ask about.')
    request = _build_request(reading, trusted)
    if trusted.fga:
        _add_fga(request, trusted.application)
    return Mapped(request, reading.supported)


def outcome(response: EngineResponse, supported: list[str] | None, profile: bool) -> Outcome:
    fault = response.decision is EngineDecision.INDETERMINATE and response.status_code != _MISSING
    return outcome_with_fault(response, fault, supported, profile)


def outcome_with_fault(response: EngineResponse, fault: bool, supported: list[str] | None, profile: bool) -> Outcome:
    discharged = []
    undischargeable = []
    for obligation in response.obligations:
        if obligation.id == _LOG:
            discharged.append(obligation.id)
        else:
            undischargeable.append(obligation.id)
    permit = response.decision is EngineDecision.PERMIT
    decision = (not fault) and permit and not undischargeable
    if fault:
        why = "The PDP could not evaluate the request (it said " + response.decision.as_string() + ")."
    elif not permit:
        why = "The policy said " + response.decision.as_string() + ", and anything that is not Permit is a refusal."
    elif not undischargeable:
        why = "The policy said Permit."
    else:
        why = (
            "The policy said Permit, but the decision carries obligation(s) this PEP cannot discharge ("
            + ", ".join(undischargeable)
            + "); a PEP that cannot fulfil an obligation must not grant the access."
        )
    handed: list[Handed] = []
    problems: list[str] = []
    if not fault and profile and supported is not None:
        profiled = _profile(response)
        problems = profiled[1]
        all_declared = bool(profiled[0]) and not problems and all(item.kind in supported for item in profiled[0])
        if all_declared:
            handed = profiled[0]
            undischargeable = []
            if permit:
                decision = True
                why = "The policy said Permit, with obligations the caller declared it carries out."
    return Outcome(decision, fault, response.decision, why, discharged, undischargeable, handed, problems)


def read_row(value) -> Row:
    if is_text(value):
        try:
            import json
            value = json.loads(value)
        except Exception as error:
            detail = str(error) or type(error).__name__
            raise _row_refused("STS-AUTHZEN-0010", "a catalogue row given as text must be JSON: " + detail) from None
    if not is_object(value):
        raise _row_refused("STS-AUTHZEN-0010", "a catalogue row is a JSON object: object, property, attributeId, and optionally category, dataType, multiplicity and description")
    unknown = ['"' + _clip(key, 40) + '"' for key in keys_in_js_order(value) if key not in _ROW_MEMBERS]
    if unknown:
        raise _row_refused("STS-AUTHZEN-0010", "a catalogue row has no member " + ", ".join(unknown) + "; its members are " + ", ".join(_ROW_MEMBERS))
    object_name = _member(value, "object")
    default_category = next((pair[1] for pair in _OBJECTS if pair[0] == object_name), None)
    if default_category is None:
        raise _row_refused("STS-AUTHZEN-0010", "object is one of subject, resource, action, context")
    property_path = _member(value, "property")
    segments = [] if property_path == "" else property_path.split(".")
    segments_ok = 0 < len(segments) <= _MAX_PATH_DEPTH and all(_PATH.fullmatch(segment) for segment in segments)
    if not segments_ok:
        raise _row_refused("STS-AUTHZEN-0010", "property is a member name or a dotted path of at most " + str(_MAX_PATH_DEPTH) + " names, each of letters, digits, _ $ @ : or -")
    if object_name == "context" and segments[0] in _ADAPTER_CONTEXT:
        raise _row_refused("STS-AUTHZEN-0011", "context." + segments[0] + " is read by the adapter itself and is never a policy property")
    if object_name == "context" and segments[0] in _BINDING_CONTEXT:
        raise _row_refused("STS-AUTHZEN-0011", "context." + segments[0] + " is read by the token-exchange binding's fixed rules, which a row may add to but never override")
    attribute_id = _member(value, "attributeId")
    if not attribute_id or utf16_len(attribute_id) > _MAX_ATTRIBUTE_ID or _any_js_space(attribute_id):
        raise _row_refused("STS-AUTHZEN-0010", "attributeId is a non-empty identifier without white space, of at most " + str(_MAX_ATTRIBUTE_ID) + " characters")
    category_given = _member(value, "category")
    category = default_category
    if category_given:
        category = next((pair[1] for pair in _CATEGORIES if category_given in pair), None)
        if category is None:
            raise _row_refused("STS-AUTHZEN-0010", "category is one of access-subject, recipient-subject, intermediary-subject, codebase, requesting-machine, resource, action, environment, or its XACML URI")
    type_given = _member(value, "dataType") or "string"
    data_type = next((pair[1] for pair in _DATATYPES if type_given in pair), None)
    if data_type is None:
        raise _row_refused("STS-AUTHZEN-0010", "dataType is one of string, boolean, integer, double, time, date, dateTime, dayTimeDuration, yearMonthDuration, anyURI, hexBinary, base64Binary, rfc822Name, x500Name, dnsName, ipAddress, or its URI")
    multiplicity = _member(value, "multiplicity")
    if multiplicity in ("", "single"):
        bag = False
    elif multiplicity == "bag":
        bag = True
    else:
        raise _row_refused("STS-AUTHZEN-0010", "multiplicity is single or bag")
    reserved = _reserved(attribute_id, category)
    if reserved is not None:
        raise reserved
    return Row(object_name, ".".join(segments), attribute_id, category, data_type, bag)


def number_text(n: float) -> str:
    return V.js_number(n)


def keys_in_js_order(mapping: dict) -> list[str]:
    indexed = []
    rest = []
    for key in mapping:
        index = _array_index(key)
        if index is None:
            rest.append(key)
        else:
            indexed.append((index, key))
    indexed.sort(key=lambda item: item[0])
    return [key for _, key in indexed] + rest


def lexical(data_type: str, value) -> str | None:
    if value is None:
        return None
    if is_text(value):
        return value if utf16_len(value) <= _MAX_VALUE else None
    if is_bool(value):
        return ("true" if value else "false") if data_type == BOOLEAN else None
    if is_number(value):
        if data_type == INTEGER and is_integral(value):
            if abs(value) > _MAX_SAFE:
                return None
            return number_text(float(value))
        n = float(value)
        if n != n or n in (float("inf"), float("-inf")):
            return None
        if data_type == INTEGER:
            if n != round(n) or abs(n) > _MAX_SAFE:
                return None
            return number_text(n)
        if data_type == DOUBLE:
            return number_text(n)
        return None
    return None


def lexically_valid(data_type: str, text: str) -> bool:
    if data_type == BOOLEAN:
        trimmed = V.trim_unicode(text)
        return trimmed in ("true", "false", "1", "0")
    if data_type == INTEGER:
        return _INTEGER_LEX.fullmatch(V.trim_unicode(text)) is not None
    if data_type == DOUBLE:
        return _valid_double(V.trim_unicode(text))
    if data_type == DATE:
        return _temporal(_DATE_LEX, text, True, False)
    if data_type == TIME:
        return _temporal(_TIME_LEX, text, False, True)
    if data_type == DATETIME:
        return _temporal(_DATETIME_LEX, text, True, True)
    if data_type == YEARMONTH_DURATION:
        return _valid_year_month(V.trim_unicode(text))
    if data_type == DAYTIME_DURATION:
        return _valid_day_time(V.trim_unicode(text))
    if data_type == HEXBINARY:
        trimmed = V.trim_unicode(text)
        if len(trimmed) % 2 != 0:
            return False
        return all(("0" <= c <= "9") or ("a" <= c <= "f") or ("A" <= c <= "F") for c in trimmed)
    if data_type == BASE64BINARY:
        return _valid_base64(text)
    if data_type == RFC822NAME:
        return _valid_rfc822(V.trim_unicode(text))
    if data_type == X500NAME:
        return _valid_x500(V.trim_unicode(text))
    if data_type == DNSNAME:
        return _valid_dns(V.trim_unicode(text))
    if data_type == IPADDRESS:
        return _valid_ip(V.trim_unicode(text))
    return True


def utf16_len(text: str) -> int:
    return sum(2 if ord(char) > 0xFFFF else 1 for char in text)


def _row_refused(code: str, message: str) -> Refusal:
    return Refusal(400, code, message)


def _refused(code: str, message: str) -> Refusal:
    return Refusal(400, code, message)


def _reserved(attribute_id: str, category: str) -> Refusal | None:
    if attribute_id.lower().startswith(_RESERVED):
        return _row_refused("STS-AUTHZEN-0011", '"' + attribute_id + '" is in ' + _RESERVED + ", where the trusted facts live; a request-supplied value suppresses the PIP, so a row onto it would let a caller forge one")
    if attribute_id in _ADAPTER_IDS:
        return _row_refused("STS-AUTHZEN-0011", '"' + attribute_id + '" is written from subject.id, action.name or resource.id, or supplied by the PDP, and from nothing else')
    if category in _SUBJECT_CATEGORIES and _BARE.fullmatch(attribute_id):
        return _row_refused("STS-AUTHZEN-0012", '"' + attribute_id + '" in a subject category names a directory attribute, which the directory answers; map the property onto an identifier of your own, such as urn:example:' + attribute_id)
    return None


def _add_fga(request: Request, application: str) -> None:
    include = True
    for category in request.categories:
        for attribute in category.attributes:
            include = attribute.include_in_result
            _put(request, Names.RESOURCE, "urn:sts:xacml:fga:application", application, include)
            _put(request, Names.ENVIRONMENT, "urn:sts:xacml:fga:stage", "access", include)
            return
    _put(request, Names.RESOURCE, "urn:sts:xacml:fga:application", application, include)
    _put(request, Names.ENVIRONMENT, "urn:sts:xacml:fga:stage", "access", include)


def _put(request: Request, category: str, attribute_id: str, value: str | None, include: bool) -> None:
    values = []
    if value:
        values.append(AttributeValue.string(value))
    attribute = Attribute(attribute_id, None, include, values)
    for existing in request.categories:
        if existing.category == category:
            existing.attributes.append(attribute)
            return
    request.categories.append(Category(category, False, [attribute]))


class _Reading:
    def __init__(self, required: list[str], application: str, supported, supplied: list[str], attributes: list) -> None:
        self.required = required
        self.application = application
        self.supported = supported
        self.supplied = supplied
        self.attributes = attributes


def _read_evaluation(body, rows: list[Row]) -> _Reading:
    if not is_object(body):
        raise _refused("STS-AUTHZEN-0001", "An access evaluation is a JSON object with subject, action, resource and, optionally, context.")
    required = []
    for entity in _ENTITIES:
        if entity[0] not in body:
            wanted = [entity[0] + "." + member for member in entity[1:]]
            raise _refused("STS-AUTHZEN-0002", "The request has no " + entity[0] + "; AuthZEN requires " + " and ".join(wanted) + ".")
        obj = body.get(entity[0])
        if not is_object(obj):
            raise _refused("STS-AUTHZEN-0003", entity[0] + " is a JSON object.")
        for member in entity[1:]:
            value = obj.get(member)
            if value is None or (is_text(value) and value == ""):
                raise _refused("STS-AUTHZEN-0002", entity[0] + "." + member + " is required, as a non-empty string.")
            if is_text(value) and utf16_len(value) <= _MAX_TEXT:
                required.append(value)
            else:
                raise _refused("STS-AUTHZEN-0003", entity[0] + "." + member + " is a string of at most " + str(_MAX_TEXT) + " characters.")
        if "properties" in obj and not is_object(obj.get("properties")):
            raise _refused("STS-AUTHZEN-0003", entity[0] + ".properties is a JSON object.")
    if "context" not in body:
        context = {}
    elif is_object(body.get("context")):
        context = body.get("context")
    else:
        raise _refused("STS-AUTHZEN-0003", "context is a JSON object.")
    application_node = context.get("application")
    if application_node is None:
        application = ""
    elif is_text(application_node) and application_node and utf16_len(application_node) <= _MAX_TEXT:
        application = application_node
    else:
        raise _refused("STS-AUTHZEN-0003", "context.application is a non-empty string naming an application this caller may ask about.")
    supported = None
    if context.get("supported_obligations") is not None:
        supported = _declared(context.get("supported_obligations"))
    approval = False
    approval_node = context.get("approval")
    if approval_node is not None:
        ident = approval_node.get("id") if is_object(approval_node) else None
        well = is_object(approval_node) and is_text(ident) and ident and utf16_len(ident) <= _MAX_TEXT
        if not well:
            raise _refused("STS-AUTHZEN-0003", "context.approval is the approval object a completed access request returned, with its id.")
        approval = True
    supplied = ["subject.type", "subject.id", "action.name", "resource.type", "resource.id"]
    if application:
        supplied.append("context.application")
    if supported is not None:
        supplied.append("context.supported_obligations")
    if approval:
        supplied.append("context.approval")
    walker = _Walker(rows, supplied)
    for entity in ("subject", "action", "resource"):
        properties = body[entity].get("properties")
        if is_object(properties):
            walker.walk(entity, entity + ".properties.", properties, "", 0)
    rest = {key: context[key] for key in context if key not in _ADAPTER_CONTEXT}
    walker.walk("context", "context.", rest, "", 0)
    return _Reading(required, application, supported, walker.supplied, walker.attributes)


def _declared(value) -> list[str]:
    refusal = _refused("STS-AUTHZEN-0003", "context.supported_obligations is an array of at most 32 obligation type names.")
    if not is_array(value) or len(value) > 32:
        raise refusal
    out = []
    for item in value:
        if not is_text(item) or utf16_len(item) > 64:
            raise refusal
        out.append(item)
    return out


class _MappedAttribute:
    def __init__(self, row: Row, values: list[str]) -> None:
        self.row = row
        self.values = values


class _Walker:
    def __init__(self, rows: list[Row], supplied: list[str]) -> None:
        self.rows = rows
        self.supplied = supplied
        self.attributes: list[_MappedAttribute] = []

    def walk(self, object_name: str, shown: str, members: dict, prefix: str, depth: int) -> None:
        for key in keys_in_js_order(members):
            path = key if prefix == "" else prefix + "." + key
            named = shown + path
            value = members.get(key)
            row = next((candidate for candidate in self.rows if candidate.object == object_name and candidate.property == path), None)
            branch = row is None and any(candidate.object == object_name and candidate.property.startswith(path + ".") for candidate in self.rows)
            if row is None and not (branch and is_object(value)):
                raise _refused("STS-AUTHZEN-0004", _clip(named, 200) + " is not in this realm's AuthZEN attribute catalogue, and an undeclared property is refused in every mode.")
            if value is None:
                raise _refused("STS-AUTHZEN-0005", _clip(named, 200) + " is null, which is neither absent nor empty: leave it out, or send a value.")
            self.supplied.append(named)
            if row is not None:
                self.attributes.append(_MappedAttribute(row, _row_values(row, value, named)))
            else:
                if depth + 1 > _MAX_NESTING:
                    raise _refused("STS-AUTHZEN-0008", _clip(named, 200) + " is nested too deeply.")
                if is_object(value):
                    self.walk(object_name, shown, value, path, depth + 1)


def _build_request(reading: _Reading, trusted: Trusted) -> Request:
    builder = _Builder()
    builder.text(Names.ACCESS_SUBJECT, SUBJECT_ID, [reading.required[1]])
    builder.text(Names.ACCESS_SUBJECT, AUTHZEN_SUBJECT_TYPE, _one(reading.required[0]))
    builder.text(Names.ACTION, ACTION_ID, [reading.required[2]])
    builder.text(Names.RESOURCE, RESOURCE_ID, [reading.required[4]])
    builder.text(Names.RESOURCE, AUTHZEN_RESOURCE_TYPE, _one(reading.required[3]))
    builder.text(Names.ENVIRONMENT, PROTOCOL, ["authzen"])
    builder.text(Names.ENVIRONMENT, REALM, _one(trusted.realm))
    builder.text(Names.ENVIRONMENT, AUTHZEN_CALLER, _one(trusted.caller))
    builder.text(Names.ENVIRONMENT, AUTHZEN_APPLICATION, _one(trusted.application))
    builder.text(Names.ENVIRONMENT, AUTHZEN_SUPPLIED, reading.supplied)
    for mapped in reading.attributes:
        builder.add(mapped.row.category, mapped.row.attribute_id, mapped.values, mapped.row.data_type)
    return builder.build()


def _one(value: str | None) -> list[str]:
    if not value:
        return []
    return [value]


def _profile(response: EngineResponse) -> tuple[list[Handed], list[str]]:
    handed: list[Handed] = []
    problems: list[str] = []
    for obligation in response.obligations:
        if obligation.id == _LOG:
            continue
        named = obligation.id[len(_OBLIGATION_PREFIX):] if obligation.id.startswith(_OBLIGATION_PREFIX) else ""
        kind = "custom"
        required: tuple[str, ...] = ()
        arrays: tuple[str, ...] = ()
        if named == "step-up":
            kind, required, arrays = "step-up", ("acr_value",), ("amr_values",)
        elif named == "notification":
            kind, required, arrays = "notification", ("to", "body"), ("to",)
        elif named == "session_termination":
            kind, required, arrays = "session_termination", ("subject",), ()
        properties: dict = {}
        if kind == "custom":
            properties["xacml_obligation"] = obligation.id
        for assignment in obligation.assignments or []:
            colon = assignment.attribute_id.rfind(":")
            name = assignment.attribute_id if colon < 0 else assignment.attribute_id[colon + 1:]
            if not name:
                continue
            existing = properties.get(name)
            if existing is None and name in arrays:
                properties[name] = [assignment.value]
            elif existing is None:
                properties[name] = assignment.value
            elif is_array(existing):
                existing.append(assignment.value)
            else:
                properties[name] = [existing, assignment.value]
        missing = []
        for name in required:
            held = properties.get(name)
            if held is None or (is_text(held) and held == ""):
                missing.append(name)
        if missing:
            problems.append(obligation.id + " is a " + kind + " obligation without " + ", ".join(missing))
            continue
        handed.append(Handed(kind, {"id": "obligation-" + str(len(handed) + 1), "type": kind, "properties": properties}))
    return handed, problems


def _row_values(row: Row, value, named: str) -> list[str]:
    shown = _clip(named, 200)
    if is_object(value):
        raise _refused("STS-AUTHZEN-0008", shown + " is an object, which reaches a request only through rows for its own members (" + shown + ".<member>).")
    if is_array(value) and not row.bag:
        raise _refused("STS-AUTHZEN-0007", shown + " is an array, and its row sends a single value.")
    items = list(value) if is_array(value) else [value]
    if len(items) > _MAX_BAG:
        raise _refused("STS-AUTHZEN-0007", shown + " carries more than " + str(_MAX_BAG) + " values.")
    out = []
    for item in items:
        if item is None:
            raise _refused("STS-AUTHZEN-0005", shown + " holds a null, which is not a value.")
        if is_object(item) or is_array(item):
            raise _refused("STS-AUTHZEN-0008", shown + " holds an object or an array; a bag holds scalars.")
        text = lexical(row.data_type, item)
        if text is None:
            raise _refused("STS-AUTHZEN-0006", shown + " is a JSON " + _json_kind(item) + ", which does not reach its row's " + _type_label(row.data_type) + ".")
        if not lexically_valid(row.data_type, text):
            raise _refused("STS-AUTHZEN-0006", shown + " is not a valid " + _type_label(row.data_type) + ".")
        out.append(text)
    return out


def _type_label(uri: str) -> str:
    return next((pair[0] for pair in _DATATYPES if pair[1] == uri), uri)


def _json_kind(value) -> str:
    if is_text(value):
        return "string"
    if is_number(value):
        return "number"
    if is_bool(value):
        return "boolean"
    return "object"


def _temporal(pattern: re.Pattern[str], text: str, dated: bool, timed: bool) -> bool:
    caps = pattern.fullmatch(V.trim_unicode(text))
    if caps is None:
        return False
    nxt = 1
    if dated:
        month = _parse_long(caps.group(2))
        day = _parse_long(caps.group(3))
        if _parse_long(caps.group(1)) is None or month is None or day is None:
            return False
        if month < 1 or month > 12 or day < 1 or day > 31:
            return False
        nxt = 4
    if timed:
        hour = _parse_long(caps.group(nxt))
        minute = _parse_long(caps.group(nxt + 1))
        if hour is None or minute is None or caps.group(nxt + 2) is None:
            return False
        try:
            second = float(caps.group(nxt + 2))
        except ValueError:
            return False
        if hour > 24 or minute > 59 or second >= 61.0:
            return False
    return True


def _parse_long(text: str | None) -> int | None:
    if text is None:
        return None
    try:
        value = int(text)
    except ValueError:
        return None
    if abs(value) > _LONG_MAX:
        return None
    return value


def _valid_year_month(text: str) -> bool:
    caps = _YEAR_MONTH.fullmatch(text)
    if caps is None:
        return False
    any_unit = False
    for i in (1, 2):
        if caps.group(i) is not None:
            any_unit = True
            if _parse_long(caps.group(i)) is None:
                return False
    return any_unit


def _valid_day_time(text: str) -> bool:
    caps = _DAY_TIME.fullmatch(text)
    if caps is None or text.endswith("T"):
        return False
    if not any(caps.group(i) is not None for i in (1, 2, 3, 4)):
        return False
    for i in (1, 2, 3):
        if caps.group(i) is not None and _parse_long(caps.group(i)) is None:
            return False
    return True


def _valid_double(text: str) -> bool:
    if text in ("INF", "+INF", "-INF", "NaN"):
        return True
    if _DOUBLE_LEX.fullmatch(text) is None:
        return False
    try:
        float(text)
        return True
    except ValueError:
        return False


def _valid_base64(text: str) -> bool:
    compact = "".join(char for char in text if not V.is_unicode_space(ord(char)))
    end = len(compact)
    while end > 0 and compact[end - 1] == "=":
        end -= 1
    raw = compact[:end]
    if len(compact) % 4 != 0 or len(compact) - len(raw) > 2:
        return False
    return all(("A" <= c <= "Z") or ("a" <= c <= "z") or ("0" <= c <= "9") or c in "+/" for c in raw)


def _valid_rfc822(text: str) -> bool:
    at = text.rfind("@")
    if at < 0:
        return False
    local, domain = text[:at], text[at + 1:]
    return bool(local) and bool(domain) and _clean_rfc822(local) and _clean_rfc822(domain)


def _clean_rfc822(text: str) -> bool:
    return all(not V.is_unicode_space(ord(char)) and char != "@" for char in text)


def _valid_x500(text: str) -> bool:
    if not text:
        return False
    pieces = [""]
    escaped = False
    quoted = False
    for char in text:
        if escaped:
            escaped = False
            pieces[-1] += char
        elif char == "\\":
            escaped = True
            pieces[-1] += char
        elif char == '"':
            quoted = not quoted
            pieces[-1] += char
        elif char == "," and not quoted:
            pieces.append("")
        else:
            pieces[-1] += char
    for piece in pieces:
        trimmed = V.trim_unicode(piece)
        eq = trimmed.find("=")
        if eq <= 0:
            return False
    return True


def _valid_ports(ports: str) -> bool:
    if not ports or "-" in ports:
        return True
    trimmed = ports
    while trimmed and V.is_unicode_space(ord(trimmed[0])):
        trimmed = trimmed[1:]
    if trimmed[:1] in "-+":
        trimmed = trimmed[1:]
    digits = 0
    while digits < len(trimmed) and "0" <= trimmed[digits] <= "9":
        digits += 1
    if digits == 0:
        return False
    return _parse_long(trimmed[:digits]) is not None


def _valid_dns(text: str) -> bool:
    colon = text.find(":")
    host = text if colon < 0 else text[:colon]
    ports = "" if colon < 0 else text[colon + 1:]
    if not host or any(V.is_unicode_space(ord(char)) for char in host):
        return False
    return _valid_ports(ports)


def _valid_ip(text: str) -> bool:
    if not text:
        return False
    if text[0] == "[":
        close = text.find("]")
        if close < 0:
            return False
        rest = text[close + 1:]
    else:
        colon = text.find(":")
        rest = "" if colon < 0 else text[colon:]
    if rest.startswith(":"):
        rest = rest[1:]
    return _valid_ports(rest)


def _js_space(code: int) -> bool:
    return code == 0xFEFF or V.is_unicode_space(code)


def _js_trim(text: str) -> str:
    start = 0
    end = len(text)
    while start < end and _js_space(ord(text[start])):
        start += 1
    while end > start and _js_space(ord(text[end - 1])):
        end -= 1
    return text[start:end]


def _any_js_space(text: str) -> bool:
    return any(_js_space(ord(char)) for char in text)


def _clip(text: str, limit: int) -> str:
    used = 0
    out = []
    for char in text:
        width = 2 if ord(char) > 0xFFFF else 1
        if used + width > limit:
            break
        out.append(char)
        used += width
    return "".join(out)


def _array_index(key: str) -> int | None:
    if not key or any(char < "0" or char > "9" for char in key):
        return None
    if key != "0" and key[0] == "0":
        return None
    try:
        value = int(key)
    except ValueError:
        return None
    if 0 <= value < 4_294_967_295:
        return value
    return None


def _member(given: dict, name: str) -> str:
    value = given.get(name)
    if not is_text(value):
        return ""
    return _js_trim(value)


class _Builder:
    def __init__(self) -> None:
        self.categories: list[Category] = []

    def add(self, category: str, attribute_id: str, values: list[str], data_type: str) -> None:
        index = next((i for i, item in enumerate(self.categories) if item.category == category), -1)
        if index < 0:
            self.categories.append(Category(category, False, []))
            index = len(self.categories) - 1
        typed = [AttributeValue(data_type, value) for value in values]
        self.categories[index].attributes.append(Attribute(attribute_id, None, True, typed))

    def text(self, category: str, attribute_id: str, values: list[str]) -> None:
        self.add(category, attribute_id, values, Names.STRING)

    def build(self) -> Request:
        return Request(True, False, self.categories)
