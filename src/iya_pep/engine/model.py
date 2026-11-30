# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""Compiled policy shapes and the request the engine evaluates."""

from __future__ import annotations

from enum import Enum


class EngineDecision(Enum):
    PERMIT = "Permit"
    DENY = "Deny"
    NOT_APPLICABLE = "NotApplicable"
    INDETERMINATE = "Indeterminate"

    def as_string(self) -> str:
        return self.value

    def __str__(self) -> str:
        return self.value


class StatusCode(Enum):
    MISSING_ATTRIBUTE = "urn:oasis:names:tc:xacml:1.0:status:missing-attribute"
    SYNTAX_ERROR = "urn:oasis:names:tc:xacml:1.0:status:syntax-error"
    PROCESSING_ERROR = "urn:oasis:names:tc:xacml:1.0:status:processing-error"

    def uri(self) -> str:
        return self.value


class Indet(Exception):
    """An evaluation failure: the expression is Indeterminate."""

    def __init__(self, status: StatusCode, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail

    @staticmethod
    def processing(message: str) -> "Indet":
        return Indet(StatusCode.PROCESSING_ERROR, message)

    @staticmethod
    def syntax(message: str) -> "Indet":
        return Indet(StatusCode.SYNTAX_ERROR, message)

    @staticmethod
    def missing(message: str) -> "Indet":
        return Indet(StatusCode.MISSING_ATTRIBUTE, message)


class Type(Enum):
    STRING = "string"
    BOOLEAN = "boolean"
    INTEGER = "integer"
    DOUBLE = "double"
    TIME = "time"
    DATE = "date"
    DATE_TIME = "dateTime"
    DAY_TIME_DURATION = "dayTimeDuration"
    YEAR_MONTH_DURATION = "yearMonthDuration"
    ANY_URI = "anyURI"
    HEX_BINARY = "hexBinary"
    BASE64_BINARY = "base64Binary"
    RFC822_NAME = "rfc822Name"
    X500_NAME = "x500Name"
    DNS_NAME = "dnsName"
    IP_ADDRESS = "ipAddress"
    XPATH_EXPRESSION = "xpathExpression"
    OTHER = ""

    def uri(self) -> str | None:
        return _TYPE_URI.get(self)

    def short_name(self) -> str:
        return self.value

    def is_ordered(self) -> bool:
        return self in {
            Type.STRING,
            Type.INTEGER,
            Type.DOUBLE,
            Type.TIME,
            Type.DATE,
            Type.DATE_TIME,
            Type.DAY_TIME_DURATION,
            Type.YEAR_MONTH_DURATION,
        }


_XS = "http://www.w3.org/2001/XMLSchema#"
_LEGACY_XQ = "http://www.w3.org/TR/2002/WD-xquery-operators-20020816#"
_TYPE_URI = {
    Type.STRING: _XS + "string",
    Type.BOOLEAN: _XS + "boolean",
    Type.INTEGER: _XS + "integer",
    Type.DOUBLE: _XS + "double",
    Type.TIME: _XS + "time",
    Type.DATE: _XS + "date",
    Type.DATE_TIME: _XS + "dateTime",
    Type.DAY_TIME_DURATION: _XS + "dayTimeDuration",
    Type.YEAR_MONTH_DURATION: _XS + "yearMonthDuration",
    Type.ANY_URI: _XS + "anyURI",
    Type.HEX_BINARY: _XS + "hexBinary",
    Type.BASE64_BINARY: _XS + "base64Binary",
    Type.RFC822_NAME: "urn:oasis:names:tc:xacml:1.0:data-type:rfc822Name",
    Type.X500_NAME: "urn:oasis:names:tc:xacml:1.0:data-type:x500Name",
    Type.DNS_NAME: "urn:oasis:names:tc:xacml:2.0:data-type:dnsName",
    Type.IP_ADDRESS: "urn:oasis:names:tc:xacml:2.0:data-type:ipAddress",
    Type.XPATH_EXPRESSION: "urn:oasis:names:tc:xacml:3.0:data-type:xpathExpression",
}
_FROM_XS = {
    "string": Type.STRING,
    "boolean": Type.BOOLEAN,
    "integer": Type.INTEGER,
    "double": Type.DOUBLE,
    "time": Type.TIME,
    "date": Type.DATE,
    "dateTime": Type.DATE_TIME,
    "dayTimeDuration": Type.DAY_TIME_DURATION,
    "yearMonthDuration": Type.YEAR_MONTH_DURATION,
    "anyURI": Type.ANY_URI,
    "hexBinary": Type.HEX_BINARY,
    "base64Binary": Type.BASE64_BINARY,
}
FAMILY = (
    Type.STRING,
    Type.BOOLEAN,
    Type.INTEGER,
    Type.DOUBLE,
    Type.TIME,
    Type.DATE,
    Type.DATE_TIME,
    Type.DAY_TIME_DURATION,
    Type.YEAR_MONTH_DURATION,
    Type.ANY_URI,
    Type.HEX_BINARY,
    Type.BASE64_BINARY,
    Type.RFC822_NAME,
    Type.X500_NAME,
    Type.DNS_NAME,
    Type.IP_ADDRESS,
)


def type_from_uri(uri: str) -> Type:
    if uri.startswith(_XS):
        return _FROM_XS.get(uri[len(_XS):], Type.OTHER)
    if uri == "urn:oasis:names:tc:xacml:1.0:data-type:rfc822Name":
        return Type.RFC822_NAME
    if uri == "urn:oasis:names:tc:xacml:1.0:data-type:x500Name":
        return Type.X500_NAME
    if uri == "urn:oasis:names:tc:xacml:2.0:data-type:dnsName":
        return Type.DNS_NAME
    if uri == "urn:oasis:names:tc:xacml:2.0:data-type:ipAddress":
        return Type.IP_ADDRESS
    if uri == "urn:oasis:names:tc:xacml:3.0:data-type:xpathExpression":
        return Type.XPATH_EXPRESSION
    if uri.startswith(_LEGACY_XQ):
        rest = uri[len(_LEGACY_XQ):]
        if rest == "dayTimeDuration":
            return Type.DAY_TIME_DURATION
        if rest == "yearMonthDuration":
            return Type.YEAR_MONTH_DURATION
    return Type.OTHER


# Attach after the function exists so callers can write Type.from_uri.
Type.from_uri = staticmethod(type_from_uri)  # type: ignore[attr-defined]


class Names:
    ACCESS_SUBJECT = "urn:oasis:names:tc:xacml:1.0:subject-category:access-subject"
    RESOURCE = "urn:oasis:names:tc:xacml:3.0:attribute-category:resource"
    ACTION = "urn:oasis:names:tc:xacml:3.0:attribute-category:action"
    ENVIRONMENT = "urn:oasis:names:tc:xacml:3.0:attribute-category:environment"
    STATUS_OK = "urn:oasis:names:tc:xacml:1.0:status:ok"
    STRING = "http://www.w3.org/2001/XMLSchema#string"


class AttributeValue:
    def __init__(self, data_type: str, value: str) -> None:
        self.data_type = data_type
        self.value = value

    @staticmethod
    def string(value: str) -> "AttributeValue":
        return AttributeValue(Names.STRING, value)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, AttributeValue) and self.data_type == other.data_type and self.value == other.value

    def __hash__(self) -> int:
        return hash((self.data_type, self.value))

    def __str__(self) -> str:
        return self.value


class Attribute:
    def __init__(self, attribute_id: str, issuer: str | None, include_in_result: bool, values: list[AttributeValue]) -> None:
        self.attribute_id = attribute_id
        self.issuer = issuer
        self.include_in_result = include_in_result
        self.values = values


class Category:
    def __init__(self, category: str, has_content: bool, attributes: list[Attribute]) -> None:
        self.category = category
        self.has_content = has_content
        self.attributes = attributes


class Request:
    def __init__(self, return_policy_id_list: bool = False, combined_decision: bool = False,
                 categories: list[Category] | None = None) -> None:
        self.return_policy_id_list = return_policy_id_list
        self.combined_decision = combined_decision
        self.categories = [] if categories is None else categories


class Assignment:
    def __init__(self, attribute_id: str, category: str | None, issuer: str | None, data_type: str, value: str) -> None:
        self.attribute_id = attribute_id
        self.category = category
        self.issuer = issuer
        self.data_type = data_type
        self.value = value

    def __eq__(self, other: object) -> bool:
        return (
            isinstance(other, Assignment)
            and self.attribute_id == other.attribute_id
            and self.category == other.category
            and self.issuer == other.issuer
            and self.data_type == other.data_type
            and self.value == other.value
        )

    def __hash__(self) -> int:
        return hash((self.attribute_id, self.category, self.issuer, self.data_type, self.value))

    def __str__(self) -> str:
        return self.attribute_id + "=" + self.value


class Obligation:
    def __init__(self, obligation_id: str, assignments: list[Assignment]) -> None:
        self.id = obligation_id
        self.assignments = assignments

    def __str__(self) -> str:
        return self.id + str(self.assignments)


class EngineResponse:
    def __init__(self, decision: EngineDecision, obligations: list[Obligation], advice: list[Obligation], status_code: str) -> None:
        self.decision = decision
        self.obligations = obligations
        self.advice = advice
        self.status_code = status_code

    def __str__(self) -> str:
        return self.decision.as_string() + " " + self.status_code


class PolicyDocument:
    def __init__(self, policy_id: str, kind: str, version: str, is_root: bool, document: str) -> None:
        self.policy_id = policy_id
        self.kind = kind
        self.version = version
        self.is_root = is_root
        self.document = document


class CompileException(Exception):
    def __init__(self, policy_id: str, message: str) -> None:
        super().__init__("policy " + policy_id + ": " + message)
        self.policy_id = policy_id
        self.message = message


class Designator:
    def __init__(self, category: str, attribute_id: str, data_type: str, issuer: str | None) -> None:
        self.category = category
        self.attribute_id = attribute_id
        self.data_type = data_type
        self.issuer = issuer

    def __eq__(self, other: object) -> bool:
        return (
            isinstance(other, Designator)
            and self.category == other.category
            and self.attribute_id == other.attribute_id
            and self.data_type == other.data_type
            and self.issuer == other.issuer
        )

    def __hash__(self) -> int:
        return hash((self.category, self.attribute_id, self.data_type, self.issuer))

    def __lt__(self, other: "Designator") -> bool:
        return self._key() < other._key()

    def _key(self) -> tuple:
        issuer_rank = (0, "") if self.issuer is None else (1, self.issuer)
        return (self.category, self.attribute_id, self.data_type, issuer_rank)

    def __str__(self) -> str:
        return self.category + " " + self.attribute_id


class Resolver:
    def resolve(self, designator: Designator) -> list[AttributeValue] | None:
        return None


class NoResolver(Resolver):
    def resolve(self, designator: Designator) -> list[AttributeValue] | None:
        return None


class Effect(Enum):
    PERMIT = "Permit"
    DENY = "Deny"

    @staticmethod
    def parse(text: str) -> "Effect | None":
        if text == "Permit":
            return Effect.PERMIT
        if text == "Deny":
            return Effect.DENY
        return None


class AlgKind(Enum):
    DENY_OVERRIDES = "deny-overrides"
    PERMIT_OVERRIDES = "permit-overrides"
    DENY_UNLESS_PERMIT = "deny-unless-permit"
    PERMIT_UNLESS_DENY = "permit-unless-deny"
    FIRST_APPLICABLE = "first-applicable"
    ONLY_ONE_APPLICABLE = "only-one-applicable"
    LEGACY_RULE_OVERRIDES = "legacy-rule"
    LEGACY_POLICY_OVERRIDES = "legacy-policy"


class Alg:
    def __init__(self, kind: AlgKind, effect: Effect | None) -> None:
        self.kind = kind
        self.effect = effect

    @staticmethod
    def of(kind: AlgKind) -> "Alg":
        return Alg(kind, None)

    @staticmethod
    def legacy_rule(effect: Effect) -> "Alg":
        return Alg(AlgKind.LEGACY_RULE_OVERRIDES, effect)

    @staticmethod
    def legacy_policy(effect: Effect) -> "Alg":
        return Alg(AlgKind.LEGACY_POLICY_OVERRIDES, effect)
