# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The function library. A function is resolved once, at compile time."""

from __future__ import annotations

import math
import re
from decimal import Decimal
from enum import Enum
from typing import Callable

from iya_pep.engine.model import FAMILY, Indet, Type
from iya_pep.engine import values as V
from iya_pep.engine.xsd_regex import RegexTimeout, compile_xsd, matches


class Kind(Enum):
    EQUAL = "equal"
    COMPARE = "compare"
    MAKE_BAG = "bag"
    BAG_SIZE = "bag-size"
    ONE_AND_ONLY = "one-and-only"
    IS_IN = "is-in"
    INTERSECTION = "intersection"
    UNION = "union"
    AT_LEAST_ONE_MEMBER_OF = "at-least-one-member-of"
    SUBSET = "subset"
    SET_EQUALS = "set-equals"
    AND = "and"
    OR = "or"
    NOT = "not"
    N_OF = "n-of"
    INTEGER_ARITH = "integer-arith"
    INTEGER_ABS = "integer-abs"
    INTEGER_DIVIDE = "integer-divide"
    INTEGER_MOD = "integer-mod"
    DOUBLE_ARITH = "double-arith"
    DOUBLE_ABS = "double-abs"
    DOUBLE_DIVIDE = "double-divide"
    ROUND = "round"
    FLOOR = "floor"
    DOUBLE_TO_INTEGER = "double-to-integer"
    INTEGER_TO_DOUBLE = "integer-to-double"
    TEXT = "text"
    SUBSTRING = "substring"
    NORMALIZE_SPACE = "normalize-space"
    NORMALIZE_TO_LOWER_CASE = "normalize-to-lower-case"
    CONCATENATE = "concatenate"
    STRING_FROM = "string-from"
    FROM_STRING = "from-string"
    TEMPORAL_ARITH = "temporal"
    REGEXP_MATCH = "regexp-match"
    RFC822_NAME_MATCH = "rfc822Name-match"
    X500_NAME_MATCH = "x500Name-match"
    HIGHER_ORDER = "higher"
    MAP = "map"
    XPATH_NODE_COUNT = "xpath-node-count"


class Cmp(Enum):
    GT = "gt"
    GE = "ge"
    LT = "lt"
    LE = "le"


class Arith(Enum):
    ADD = "add"
    SUBTRACT = "subtract"
    MULTIPLY = "multiply"


class TextTest(Enum):
    CONTAINS = "contains"
    STARTS_WITH = "starts-with"
    ENDS_WITH = "ends-with"


class Higher(Enum):
    ANY_OF = "any-of"
    ALL_OF = "all-of"
    ANY_OF_ANY = "any-of-any"
    ALL_OF_ALL = "all-of-all"
    ALL_OF_ANY = "all-of-any"
    ANY_OF_ALL = "any-of-all"


class PatternKind(Enum):
    DYNAMIC = "dynamic"
    READY = "ready"
    INVALID = "invalid"


class Func:
    def __init__(self, kind: Kind, type_: Type | None = None, cmp: Cmp | None = None, arith: Arith | None = None,
                 text: TextTest | None = None, higher: Higher | None = None, sign: int = 0,
                 pattern_kind: PatternKind | None = None, pattern: re.Pattern[str] | None = None) -> None:
        self.kind = kind
        self.type = type_
        self.cmp = cmp
        self.arith = arith
        self.text = text
        self.higher = higher
        self.sign = sign
        self.pattern_kind = pattern_kind
        self.pattern = pattern

    def with_pattern(self, kind: PatternKind, pattern: re.Pattern[str] | None) -> "Func":
        return Func(self.kind, self.type, self.cmp, self.arith, self.text, self.higher, self.sign, kind, pattern)

    def is_lazy(self) -> bool:
        return self.kind in (Kind.AND, Kind.OR, Kind.N_OF, Kind.HIGHER_ORDER, Kind.MAP)

    def returns(self) -> Type | None:
        k = self.kind
        if k in (Kind.EQUAL, Kind.COMPARE, Kind.IS_IN, Kind.AT_LEAST_ONE_MEMBER_OF, Kind.SUBSET, Kind.SET_EQUALS,
                 Kind.AND, Kind.OR, Kind.NOT, Kind.N_OF, Kind.TEXT, Kind.REGEXP_MATCH, Kind.RFC822_NAME_MATCH,
                 Kind.X500_NAME_MATCH, Kind.HIGHER_ORDER):
            return Type.BOOLEAN
        if k in (Kind.MAKE_BAG, Kind.ONE_AND_ONLY, Kind.INTERSECTION, Kind.UNION, Kind.FROM_STRING):
            return self.type
        if k in (Kind.BAG_SIZE, Kind.INTEGER_ARITH, Kind.INTEGER_ABS, Kind.INTEGER_DIVIDE, Kind.INTEGER_MOD,
                 Kind.DOUBLE_TO_INTEGER, Kind.XPATH_NODE_COUNT):
            return Type.INTEGER
        if k in (Kind.DOUBLE_ARITH, Kind.DOUBLE_ABS, Kind.DOUBLE_DIVIDE, Kind.ROUND, Kind.FLOOR, Kind.INTEGER_TO_DOUBLE):
            return Type.DOUBLE
        if k in (Kind.SUBSTRING, Kind.NORMALIZE_SPACE, Kind.NORMALIZE_TO_LOWER_CASE, Kind.CONCATENATE, Kind.STRING_FROM):
            return Type.STRING
        if k is Kind.TEMPORAL_ARITH:
            return self.type
        return None


def plain(kind: Kind) -> Func:
    return Func(kind)


def equal(type_: Type) -> Func:
    return Func(Kind.EQUAL, type_)


def compare(cmp: Cmp) -> Func:
    return Func(Kind.COMPARE, cmp=cmp)


def make_bag(type_: Type) -> Func:
    return Func(Kind.MAKE_BAG, type_)


def one_and_only(type_: Type) -> Func:
    return Func(Kind.ONE_AND_ONLY, type_)


def intersection(type_: Type) -> Func:
    return Func(Kind.INTERSECTION, type_)


def union(type_: Type) -> Func:
    return Func(Kind.UNION, type_)


def integer_arith(arith: Arith) -> Func:
    return Func(Kind.INTEGER_ARITH, arith=arith)


def double_arith(arith: Arith) -> Func:
    return Func(Kind.DOUBLE_ARITH, arith=arith)


def text(test: TextTest) -> Func:
    return Func(Kind.TEXT, text=test)


def string_from(type_: Type) -> Func:
    return Func(Kind.STRING_FROM, type_)


def from_string(type_: Type) -> Func:
    return Func(Kind.FROM_STRING, type_)


def temporal(subject: Type, sign: int) -> Func:
    return Func(Kind.TEMPORAL_ARITH, subject, sign=sign)


def regexp(type_: Type) -> Func:
    return Func(Kind.REGEXP_MATCH, type_, pattern_kind=PatternKind.DYNAMIC)


def higher(kind: Higher) -> Func:
    return Func(Kind.HIGHER_ORDER, higher=kind)


class Bag:
    def __init__(self, ty: Type, items: list) -> None:
        self.ty = ty
        self.values = items

    @staticmethod
    def empty(ty: Type) -> "Bag":
        return Bag(ty, [])

    @staticmethod
    def one(ty: Type, value) -> "Bag":
        return Bag(ty, [value])

    @staticmethod
    def bool_(value: bool) -> "Bag":
        return Bag.one(Type.BOOLEAN, V.BoolVal(value))

    @staticmethod
    def from_list(ty: Type, items: list) -> "Bag":
        if not items:
            return Bag.empty(ty)
        if len(items) == 1:
            return Bag.one(ty, items[0])
        return Bag(ty, list(items))

    def __len__(self) -> int:
        return len(self.values)

    def single(self):
        if len(self.values) != 1:
            raise Indet.processing("a single-value argument was given a bag of zero or several")
        return self.values[0]

    def as_boolean(self) -> bool:
        if self.ty is Type.BOOLEAN and len(self.values) == 1 and isinstance(self.values[0], V.BoolVal):
            return self.values[0].value
        raise Indet.processing("expected exactly one boolean")


class Expr:
    pass


class Literal(Expr):
    def __init__(self, bag: Bag) -> None:
        self.bag = bag


class BadLiteral(Expr):
    INSTANCE = None


BadLiteral.INSTANCE = BadLiteral()


class DesignatorExpr(Expr):
    def __init__(self, ident: int, must_be_present: bool) -> None:
        self.id = ident
        self.must_be_present = must_be_present


class Selector(Expr):
    INSTANCE = None


Selector.INSTANCE = Selector()


class Variable(Expr):
    def __init__(self, index: int) -> None:
        self.index = index


class Apply(Expr):
    def __init__(self, func: Func, args: list[Expr]) -> None:
        self.func = func
        self.args = args


class FunctionRef(Expr):
    def __init__(self, func: Func) -> None:
        self.func = func


_PREFIX = "urn:oasis:names:tc:xacml:"


def lookup(uri: str) -> Func | None:
    if not uri.startswith(_PREFIX):
        return None
    rest = uri[len(_PREFIX):]
    marker = ":function:"
    at = rest.find(marker)
    if at < 0:
        return None
    version = rest[:at]
    name = rest[at + len(marker):]
    named = _by_name(name)
    if named is None or named[1] != version:
        return None
    return named[0]


def _by_name(name: str) -> tuple[Func, str] | None:
    fixed = {
        "and": (plain(Kind.AND), "1.0"),
        "or": (plain(Kind.OR), "1.0"),
        "not": (plain(Kind.NOT), "1.0"),
        "n-of": (plain(Kind.N_OF), "1.0"),
        "integer-add": (integer_arith(Arith.ADD), "1.0"),
        "integer-subtract": (integer_arith(Arith.SUBTRACT), "1.0"),
        "integer-multiply": (integer_arith(Arith.MULTIPLY), "1.0"),
        "integer-abs": (plain(Kind.INTEGER_ABS), "1.0"),
        "integer-divide": (plain(Kind.INTEGER_DIVIDE), "1.0"),
        "integer-mod": (plain(Kind.INTEGER_MOD), "1.0"),
        "double-add": (double_arith(Arith.ADD), "1.0"),
        "double-subtract": (double_arith(Arith.SUBTRACT), "1.0"),
        "double-multiply": (double_arith(Arith.MULTIPLY), "1.0"),
        "double-abs": (plain(Kind.DOUBLE_ABS), "1.0"),
        "double-divide": (plain(Kind.DOUBLE_DIVIDE), "1.0"),
        "round": (plain(Kind.ROUND), "1.0"),
        "floor": (plain(Kind.FLOOR), "1.0"),
        "double-to-integer": (plain(Kind.DOUBLE_TO_INTEGER), "1.0"),
        "integer-to-double": (plain(Kind.INTEGER_TO_DOUBLE), "1.0"),
        "string-normalize-space": (plain(Kind.NORMALIZE_SPACE), "1.0"),
        "string-normalize-to-lower-case": (plain(Kind.NORMALIZE_TO_LOWER_CASE), "1.0"),
        "rfc822Name-match": (plain(Kind.RFC822_NAME_MATCH), "1.0"),
        "x500Name-match": (plain(Kind.X500_NAME_MATCH), "1.0"),
        "all-of-all": (higher(Higher.ALL_OF_ALL), "1.0"),
        "all-of-any": (higher(Higher.ALL_OF_ANY), "1.0"),
        "any-of-all": (higher(Higher.ANY_OF_ALL), "1.0"),
        "xpath-node-count": (plain(Kind.XPATH_NODE_COUNT), "3.0"),
    }.get(name)
    if name in ("string-contains", "anyURI-contains"):
        fixed = (text(TextTest.CONTAINS), "3.0")
    elif name in ("string-starts-with", "anyURI-starts-with"):
        fixed = (text(TextTest.STARTS_WITH), "3.0")
    elif name in ("string-ends-with", "anyURI-ends-with"):
        fixed = (text(TextTest.ENDS_WITH), "3.0")
    elif name in ("string-substring", "anyURI-substring"):
        fixed = (plain(Kind.SUBSTRING), "3.0")
    elif name == "string-concatenate":
        fixed = (plain(Kind.CONCATENATE), "3.0")
    elif name in ("dateTime-add-dayTimeDuration", "dateTime-add-yearMonthDuration"):
        fixed = (temporal(Type.DATE_TIME, 1), "3.0")
    elif name in ("dateTime-subtract-dayTimeDuration", "dateTime-subtract-yearMonthDuration"):
        fixed = (temporal(Type.DATE_TIME, -1), "3.0")
    elif name == "date-add-yearMonthDuration":
        fixed = (temporal(Type.DATE, 1), "3.0")
    elif name == "date-subtract-yearMonthDuration":
        fixed = (temporal(Type.DATE, -1), "3.0")
    elif name == "any-of":
        fixed = (higher(Higher.ANY_OF), "3.0")
    elif name == "all-of":
        fixed = (higher(Higher.ALL_OF), "3.0")
    elif name == "any-of-any":
        fixed = (higher(Higher.ANY_OF_ANY), "3.0")
    elif name == "map":
        fixed = (plain(Kind.MAP), "3.0")
    if fixed is not None:
        return fixed
    if name.startswith("string-from-"):
        type_ = _family_type(name[len("string-from-"):])
        if type_ is not None:
            return (string_from(type_), "3.0")
    for type_ in FAMILY:
        prefix = type_.short_name() + "-"
        if not name.startswith(prefix):
            continue
        suffix = name[len(prefix):]
        family_version = "3.0" if type_ in (Type.DAY_TIME_DURATION, Type.YEAR_MONTH_DURATION) else "1.0"
        if suffix == "from-string":
            return (from_string(type_), "3.0")
        if suffix == "regexp-match":
            if type_ is Type.STRING:
                return (regexp(type_), "1.0")
            if type_ in (Type.ANY_URI, Type.RFC822_NAME, Type.X500_NAME, Type.DNS_NAME, Type.IP_ADDRESS):
                return (regexp(type_), "2.0")
            return None
        if suffix == "equal":
            return (equal(type_), family_version)
        if suffix == "greater-than":
            return (compare(Cmp.GT), family_version) if type_.is_ordered() else None
        if suffix == "greater-than-or-equal":
            return (compare(Cmp.GE), family_version) if type_.is_ordered() else None
        if suffix == "less-than":
            return (compare(Cmp.LT), family_version) if type_.is_ordered() else None
        if suffix == "less-than-or-equal":
            return (compare(Cmp.LE), family_version) if type_.is_ordered() else None
        if suffix == "bag":
            return (make_bag(type_), family_version)
        if suffix == "bag-size":
            return (plain(Kind.BAG_SIZE), family_version)
        if suffix == "one-and-only":
            return (one_and_only(type_), family_version)
        if suffix == "is-in":
            return (plain(Kind.IS_IN), family_version)
        if suffix == "intersection":
            return (intersection(type_), family_version)
        if suffix == "union":
            return (union(type_), family_version)
        if suffix == "at-least-one-member-of":
            return (plain(Kind.AT_LEAST_ONE_MEMBER_OF), family_version)
        if suffix == "subset":
            return (plain(Kind.SUBSET), family_version)
        if suffix == "set-equals":
            return (plain(Kind.SET_EQUALS), family_version)
        return None
    return None


def _family_type(name: str) -> Type | None:
    for type_ in FAMILY:
        if type_.short_name() == name:
            return type_
    return None


def precompile(func: Func, first: Expr | None) -> Func:
    if func.kind is Kind.REGEXP_MATCH and func.pattern_kind is PatternKind.DYNAMIC and isinstance(first, Literal):
        items = first.bag.values
        if len(items) == 1 and isinstance(items[0], V.StrVal):
            compiled = compile_xsd(items[0].text)
            if compiled is None:
                return func.with_pattern(PatternKind.INVALID, None)
            return func.with_pattern(PatternKind.READY, compiled)
    return func


def _arity(args: list[Bag], n: int) -> None:
    if len(args) != n:
        raise Indet.processing("a function was given the wrong number of arguments")


def _integer(value) -> int:
    if isinstance(value, V.IntVal):
        return value.value
    raise Indet.processing("expected an integer")


def _dbl(value) -> float:
    if isinstance(value, V.DoubleVal):
        return value.value
    raise Indet.processing("expected a double")


def _text(value) -> str:
    text_value = V.text_of(value)
    if text_value is None:
        raise Indet.processing("expected a string")
    return text_value


def _require_i128(value: int) -> int:
    if not V.fits_i128(value):
        raise Indet.processing("integer arithmetic overflowed 128 bits")
    return value


def _contains(items: list, candidate) -> bool:
    return any(V.equal(item, candidate) for item in items)


def _subset(left: list, right: list) -> bool:
    return all(_contains(right, item) for item in left)


def _string_bag(text_value: str) -> Bag:
    return Bag.one(Type.STRING, V.StrVal(text_value))


def _trunc_div(a: int, b: int) -> int:
    negative = (a < 0) != (b < 0)
    q = abs(a) // abs(b)
    return -q if negative else q


def _trunc_rem(a: int, b: int) -> int:
    return a - _trunc_div(a, b) * b


def call(func: Func, args: list[Bag]) -> Bag:
    k = func.kind
    if k is Kind.EQUAL:
        _arity(args, 2)
        return Bag.bool_(V.equal(args[0].single(), args[1].single()))
    if k is Kind.COMPARE:
        _arity(args, 2)
        order = V.compare(args[0].single(), args[1].single())
        if order is None:
            raise Indet.processing("the two values are not comparable")
        result = {Cmp.GT: order > 0, Cmp.GE: order >= 0, Cmp.LT: order < 0, Cmp.LE: order <= 0}[func.cmp]
        return Bag.bool_(result)
    if k is Kind.MAKE_BAG:
        return Bag.from_list(func.type, [arg.single() for arg in args])
    if k is Kind.BAG_SIZE:
        _arity(args, 1)
        return Bag.one(Type.INTEGER, V.IntVal(len(args[0])))
    if k is Kind.ONE_AND_ONLY:
        _arity(args, 1)
        if len(args[0]) == 0:
            raise Indet.missing("one-and-only was given an empty bag")
        return Bag.one(func.type, args[0].single())
    if k is Kind.IS_IN:
        _arity(args, 2)
        return Bag.bool_(_contains(args[1].values, args[0].single()))
    if k is Kind.INTERSECTION:
        _arity(args, 2)
        out = []
        for value in args[0].values:
            if _contains(args[1].values, value) and not _contains(out, value):
                out.append(value)
        return Bag.from_list(func.type, out)
    if k is Kind.UNION:
        _arity(args, 2)
        out = []
        for arg in args:
            for value in arg.values:
                if not _contains(out, value):
                    out.append(value)
        return Bag.from_list(func.type, out)
    if k is Kind.AT_LEAST_ONE_MEMBER_OF:
        _arity(args, 2)
        return Bag.bool_(any(_contains(args[1].values, value) for value in args[0].values))
    if k is Kind.SUBSET:
        _arity(args, 2)
        return Bag.bool_(_subset(args[0].values, args[1].values))
    if k is Kind.SET_EQUALS:
        _arity(args, 2)
        return Bag.bool_(_subset(args[0].values, args[1].values) and _subset(args[1].values, args[0].values))
    if k is Kind.NOT:
        _arity(args, 1)
        value = args[0].single()
        if isinstance(value, V.BoolVal):
            return Bag.bool_(not value.value)
        raise Indet.processing("not expects a boolean")
    if k is Kind.INTEGER_ARITH:
        _arity(args, 2)
        a = _integer(args[0].single())
        b = _integer(args[1].single())
        if func.arith is Arith.ADD:
            result = a + b
        elif func.arith is Arith.SUBTRACT:
            result = a - b
        else:
            result = a * b
        return Bag.one(Type.INTEGER, V.IntVal(_require_i128(result)))
    if k is Kind.INTEGER_ABS:
        _arity(args, 1)
        a = _integer(args[0].single())
        if a == V.I128_MIN:
            raise Indet.processing("integer arithmetic overflowed 128 bits")
        return Bag.one(Type.INTEGER, V.IntVal(abs(a)))
    if k in (Kind.INTEGER_DIVIDE, Kind.INTEGER_MOD):
        _arity(args, 2)
        a = _integer(args[0].single())
        b = _integer(args[1].single())
        if b == 0:
            raise Indet.processing("division by zero")
        if a == V.I128_MIN and b == -1:
            raise Indet.processing("integer arithmetic overflowed 128 bits")
        result = _trunc_div(a, b) if k is Kind.INTEGER_DIVIDE else _trunc_rem(a, b)
        return Bag.one(Type.INTEGER, V.IntVal(result))
    if k is Kind.DOUBLE_ARITH:
        _arity(args, 2)
        a = _dbl(args[0].single())
        b = _dbl(args[1].single())
        if func.arith is Arith.ADD:
            result = a + b
        elif func.arith is Arith.SUBTRACT:
            result = a - b
        else:
            result = a * b
        return Bag.one(Type.DOUBLE, V.DoubleVal(result))
    if k in (Kind.DOUBLE_ABS, Kind.ROUND, Kind.FLOOR):
        _arity(args, 1)
        a = _dbl(args[0].single())
        if k is Kind.DOUBLE_ABS:
            result = abs(a)
        elif k is Kind.FLOOR:
            result = math.floor(a)
        else:
            result = _round_half_even(a)
        return Bag.one(Type.DOUBLE, V.DoubleVal(result))
    if k is Kind.DOUBLE_DIVIDE:
        _arity(args, 2)
        a = _dbl(args[0].single())
        b = _dbl(args[1].single())
        if b == 0.0:
            raise Indet.processing("division by zero")
        return Bag.one(Type.DOUBLE, V.DoubleVal(a / b))
    if k is Kind.DOUBLE_TO_INTEGER:
        _arity(args, 1)
        a = _dbl(args[0].single())
        t = math.ceil(a) if a < 0 else math.floor(a)
        if not math.isfinite(t) or abs(t) >= 1.7e38:
            raise Indet.processing("double-to-integer cannot convert this value")
        return Bag.one(Type.INTEGER, V.IntVal(int(Decimal.from_float(t).to_integral_value())))
    if k is Kind.INTEGER_TO_DOUBLE:
        _arity(args, 1)
        return Bag.one(Type.DOUBLE, V.DoubleVal(float(_integer(args[0].single()))))
    if k is Kind.TEXT:
        _arity(args, 2)
        needle = _text(args[0].single())
        haystack = _text(args[1].single())
        if func.text is TextTest.CONTAINS:
            result = needle in haystack
        elif func.text is TextTest.STARTS_WITH:
            result = haystack.startswith(needle)
        else:
            result = haystack.endswith(needle)
        return Bag.bool_(result)
    if k is Kind.SUBSTRING:
        _arity(args, 3)
        return _string_bag(_substring(_text(args[0].single()), _integer(args[1].single()), _integer(args[2].single())))
    if k in (Kind.NORMALIZE_SPACE, Kind.NORMALIZE_TO_LOWER_CASE):
        _arity(args, 1)
        s = _text(args[0].single())
        return _string_bag(V.trim_unicode(s) if k is Kind.NORMALIZE_SPACE else s.lower())
    if k is Kind.CONCATENATE:
        return _string_bag("".join(_text(arg.single()) for arg in args))
    if k is Kind.STRING_FROM:
        _arity(args, 1)
        written = V.write(func.type, args[0].single())
        if written is None:
            raise Indet.processing("the value is not of the type")
        return _string_bag(written)
    if k is Kind.FROM_STRING:
        _arity(args, 1)
        parsed = V.parse(func.type, _text(args[0].single()))
        if parsed is None:
            raise Indet.syntax("not a valid lexical form")
        return Bag.one(func.type, parsed)
    if k is Kind.TEMPORAL_ARITH:
        _arity(args, 2)
        temporal = args[0].single()
        if not isinstance(temporal, V.TemporalVal):
            raise Indet.processing("expected a date or dateTime")
        duration = args[1].single()
        result = None
        if isinstance(duration, V.YearMonth):
            try:
                scaled = V._mul_exact(duration.months, func.sign)
            except OverflowError:
                raise Indet.processing("the date is out of range") from None
            result = V.add_months(temporal.temporal, scaled)
        elif isinstance(duration, V.DayTime):
            result = V.add_seconds(temporal.temporal, func.sign * duration.seconds)
        else:
            raise Indet.processing("expected a duration")
        if result is None:
            raise Indet.processing("the date is out of range")
        return Bag.one(func.type, V.TemporalVal(result))
    if k is Kind.REGEXP_MATCH:
        _arity(args, 2)
        source = _text(args[0].single())
        subject = V.write(func.type, args[1].single())
        if subject is None:
            raise Indet.processing("the value is not of the type")
        if func.pattern_kind is PatternKind.INVALID:
            raise Indet.processing("the regular expression is refused or invalid")
        if func.pattern_kind is PatternKind.READY:
            compiled = func.pattern
        else:
            compiled = compile_xsd(source)
            if compiled is None:
                raise Indet.processing("the regular expression is refused or invalid")
        try:
            matched = matches(compiled, subject)
        except RegexTimeout:
            raise Indet.processing("the regular expression ran too long") from None
        return Bag.bool_(matched)
    if k is Kind.RFC822_NAME_MATCH:
        _arity(args, 2)
        pattern = _text(args[0].single())
        name = args[1].single()
        if not isinstance(name, V.Rfc822):
            raise Indet.processing("expected an rfc822Name")
        at = pattern.rfind("@")
        if at >= 0:
            matched = pattern[:at] == name.local and pattern[at + 1:].lower() == name.domain
        elif pattern.startswith("."):
            matched = name.domain.endswith(pattern.lower())
        else:
            matched = name.domain == pattern.lower()
        return Bag.bool_(matched)
    if k is Kind.X500_NAME_MATCH:
        _arity(args, 2)
        pattern = args[0].single()
        subject = args[1].single()
        if not isinstance(pattern, V.X500) or not isinstance(subject, V.X500):
            raise Indet.processing("expected two x500Names")
        size = len(pattern.rdns)
        matched = size <= len(subject.rdns) and V.x500_equal(pattern.rdns, subject.rdns[len(subject.rdns) - size:])
        return Bag.bool_(matched)
    if k is Kind.XPATH_NODE_COUNT:
        raise Indet.processing("XPath is not evaluated by this engine")
    raise Indet.processing("a lazy function cannot be applied to values")


def _round_half_even(a: float) -> float:
    if not math.isfinite(a):
        return a
    floor = math.floor(a)
    difference = a - floor
    if difference > 0.5 or (difference == 0.5 and math.fmod(floor, 2.0) != 0.0):
        return floor + 1.0
    return floor


def _utf16_units(subject: str) -> list[str]:
    units = []
    for ch in subject:
        cp = ord(ch)
        if cp > 0xFFFF:
            base = cp - 0x10000
            units.append(chr(0xD800 + (base >> 10)))
            units.append(chr(0xDC00 + (base & 0x3FF)))
        else:
            units.append(ch)
    return units


def _utf16_lossy(units: list[str]) -> str:
    out = []
    i = 0
    while i < len(units):
        c = units[i]
        o = ord(c)
        if 0xD800 <= o <= 0xDBFF:
            if i + 1 < len(units) and 0xDC00 <= ord(units[i + 1]) <= 0xDFFF:
                low = ord(units[i + 1])
                out.append(chr(0x10000 + ((o - 0xD800) << 10) + (low - 0xDC00)))
                i += 2
            else:
                out.append("\uFFFD")
                i += 1
        elif 0xDC00 <= o <= 0xDFFF:
            out.append("\uFFFD")
            i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _substring(subject: str, start: int, end: int) -> str:
    units = _utf16_units(subject)
    length = len(units)
    stop = length if end == -1 else end
    if start < 0 or start > length or stop > length or (end != -1 and end < start):
        raise Indet.processing("substring indices out of range")
    return _utf16_lossy(units[start:max(stop, start)])


EvalFn = Callable[[Expr], Bag]


def call_lazy(func: Func, args: list[Expr], eval_expr: EvalFn) -> Bag:
    if func.kind is Kind.AND:
        for arg in args:
            if not eval_expr(arg).as_boolean():
                return Bag.bool_(False)
        return Bag.bool_(True)
    if func.kind is Kind.OR:
        for arg in args:
            if eval_expr(arg).as_boolean():
                return Bag.bool_(True)
        return Bag.bool_(False)
    if func.kind is Kind.N_OF:
        return _n_of(args, eval_expr)
    if func.kind is Kind.HIGHER_ORDER:
        applied = _function_argument(args)
        if len(args) != 3:
            raise Indet.processing("a higher-order function takes a function and two arguments")
        a = eval_expr(args[1])
        b = eval_expr(args[2])
        return Bag.bool_(_quantify(func.higher, applied, a, b))
    if func.kind is Kind.MAP:
        return _map(args, eval_expr)
    raise Indet.processing("not a lazy function")


def _n_of(args: list[Expr], eval_expr: EvalFn) -> Bag:
    if not args:
        raise Indet.processing("n-of needs its count")
    count = eval_expr(args[0])
    if count.ty is not Type.INTEGER or len(count.values) != 1 or not isinstance(count.values[0], V.IntVal):
        raise Indet.processing("n-of's count must be one integer")
    n = count.values[0].value
    rest = len(args) - 1
    if n < 0 or n > rest:
        raise Indet.processing("n-of's count cannot be satisfied")
    found = 0
    for arg in args[1:]:
        if found >= n:
            break
        if eval_expr(arg).as_boolean():
            found += 1
    return Bag.bool_(found >= n)


def _map(args: list[Expr], eval_expr: EvalFn) -> Bag:
    applied = _function_argument(args)
    bags = [eval_expr(arg) for arg in args[1:]]
    if not bags:
        raise Indet.processing("map takes a function and a bag")
    target = bags.pop()
    result_type = None
    items = []
    for candidate in target.values:
        bags.append(Bag.one(target.ty, candidate))
        produced = call(applied, bags)
        bags.pop()
        items.append(produced.single())
        result_type = produced.ty
    ty = result_type if result_type is not None else applied.returns()
    if ty is None:
        ty = target.ty
    return Bag.from_list(ty, items)


def _function_argument(args: list[Expr]) -> Func:
    if args and isinstance(args[0], FunctionRef):
        return args[0].func
    raise Indet.processing("a higher-order function needs a <Function> first")


def _apply_pair(func: Func, left_type: Type, left, right_type: Type, right) -> bool:
    if func.is_lazy():
        raise Indet.processing("a lazy function cannot be applied to values")
    return call(func, [Bag.one(left_type, left), Bag.one(right_type, right)]).as_boolean()


def _quantify(kind: Higher, func: Func, a: Bag, b: Bag) -> bool:
    if kind in (Higher.ANY_OF, Higher.ALL_OF):
        value_first = len(a) == 1 and len(b) != 1
        single = a if value_first else b
        many = b if value_first else a
        if not single.values:
            raise Indet.processing("any-of and all-of need one value against a bag")
        one = single.values[0]
        any_ = False
        all_ = True
        for candidate in many.values:
            result = (
                _apply_pair(func, single.ty, one, many.ty, candidate)
                if value_first
                else _apply_pair(func, many.ty, candidate, single.ty, one)
            )
            any_ = any_ or result
            all_ = all_ and result
        return any_ if kind is Higher.ANY_OF else all_
    if kind is Higher.ANY_OF_ANY:
        return any(_apply_pair(func, a.ty, x, b.ty, y) for x in a.values for y in b.values)
    if kind is Higher.ALL_OF_ALL:
        return all(_apply_pair(func, a.ty, x, b.ty, y) for x in a.values for y in b.values)
    if kind is Higher.ALL_OF_ANY:
        return all(any(_apply_pair(func, a.ty, x, b.ty, y) for y in b.values) for x in a.values)
    if kind is Higher.ANY_OF_ALL:
        return all(any(_apply_pair(func, a.ty, x, b.ty, y) for x in a.values) for y in b.values)
    raise Indet.processing("not a higher-order function")
