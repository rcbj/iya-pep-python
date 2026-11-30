# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""Lexical form to value, the canonical lexical form, equality and order."""

from __future__ import annotations

import math
from decimal import Decimal
from enum import Enum

from iya_pep.engine.model import Type, type_from_uri

MAX_YEAR = 999_999_999
I128_MAX = (1 << 127) - 1
I128_MIN = -(1 << 127)
LONG_MAX = (1 << 63) - 1
LONG_MIN = -(1 << 63)


class Shape(Enum):
    DATE = "date"
    TIME = "time"
    DATE_TIME = "dateTime"


class Temporal:
    def __init__(self, shape: Shape, year: int, month: int, day: int, hour: int, minute: int,
                 second: float, tz: int | None) -> None:
        self.shape = shape
        self.year = year
        self.month = month
        self.day = day
        self.hour = hour
        self.minute = minute
        self.second = second
        self.tz = tz

    def with_date(self, year: int, month: int, day: int) -> "Temporal":
        return Temporal(self.shape, year, month, day, self.hour, self.minute, self.second, self.tz)

    def with_time(self, hour: int, minute: int, second: float) -> "Temporal":
        return Temporal(self.shape, self.year, self.month, self.day, hour, minute, second, self.tz)


class Ports:
    def __init__(self, low: int | None, high: int | None) -> None:
        self.low = low
        self.high = high

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Ports) and self.low == other.low and self.high == other.high

    def __hash__(self) -> int:
        return hash((self.low, self.high))


class Rdn:
    def __init__(self, attribute: str, value: str) -> None:
        self.attribute = attribute
        self.value = value


class IpAddress:
    def __init__(self, address: str, mask: str | None, ports: Ports) -> None:
        self.address = address
        self.mask = mask
        self.ports = ports

    def __eq__(self, other: object) -> bool:
        return (
            isinstance(other, IpAddress)
            and self.address == other.address
            and self.mask == other.mask
            and self.ports == other.ports
        )

    def __hash__(self) -> int:
        return hash((self.address, self.mask, self.ports))


class StrVal:
    def __init__(self, text: str) -> None:
        self.text = text

    def __eq__(self, other: object) -> bool:
        return isinstance(other, StrVal) and self.text == other.text

    def __hash__(self) -> int:
        return hash(("s", self.text))


class BoolVal:
    def __init__(self, value: bool) -> None:
        self.value = value

    def __eq__(self, other: object) -> bool:
        return isinstance(other, BoolVal) and self.value == other.value

    def __hash__(self) -> int:
        return hash(("b", self.value))


class IntVal:
    def __init__(self, value: int) -> None:
        self.value = value

    def __eq__(self, other: object) -> bool:
        return isinstance(other, IntVal) and self.value == other.value

    def __hash__(self) -> int:
        return hash(("i", self.value))


class DoubleVal:
    def __init__(self, value: float) -> None:
        self.value = value

    def __eq__(self, other: object) -> bool:
        return isinstance(other, DoubleVal) and self.value == other.value

    def __hash__(self) -> int:
        return hash(("d", self.value))


class TemporalVal:
    def __init__(self, temporal: Temporal) -> None:
        self.temporal = temporal

    def __eq__(self, other: object) -> bool:
        return isinstance(other, TemporalVal) and self.temporal is other.temporal


class YearMonth:
    def __init__(self, months: int) -> None:
        self.months = months

    def __eq__(self, other: object) -> bool:
        return isinstance(other, YearMonth) and self.months == other.months

    def __hash__(self) -> int:
        return hash(("ym", self.months))


class DayTime:
    def __init__(self, seconds: float) -> None:
        self.seconds = seconds

    def __eq__(self, other: object) -> bool:
        return isinstance(other, DayTime) and self.seconds == other.seconds

    def __hash__(self) -> int:
        return hash(("dt", self.seconds))


class AnyUri:
    def __init__(self, text: str) -> None:
        self.text = text

    def __eq__(self, other: object) -> bool:
        return isinstance(other, AnyUri) and self.text == other.text

    def __hash__(self) -> int:
        return hash(("u", self.text))


class Hex:
    def __init__(self, data: bytes) -> None:
        self.data = data

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Hex) and self.data == other.data

    def __hash__(self) -> int:
        return hash(("h", self.data))


class Base64Val:
    def __init__(self, data: bytes) -> None:
        self.data = data

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Base64Val) and self.data == other.data

    def __hash__(self) -> int:
        return hash(("b64", self.data))


class Rfc822:
    def __init__(self, local: str, domain: str) -> None:
        self.local = local
        self.domain = domain

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Rfc822) and self.local == other.local and self.domain == other.domain

    def __hash__(self) -> int:
        return hash((self.local, self.domain))


class X500:
    def __init__(self, rdns: list[Rdn]) -> None:
        self.rdns = rdns


class Dns:
    def __init__(self, host: str, ports: Ports) -> None:
        self.host = host
        self.ports = ports

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Dns) and self.host == other.host and self.ports == other.ports

    def __hash__(self) -> int:
        return hash((self.host, self.ports))


class Ip:
    def __init__(self, address: IpAddress) -> None:
        self.address = address

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Ip) and self.address == other.address

    def __hash__(self) -> int:
        return hash(self.address)


class XPath:
    def __init__(self, text: str) -> None:
        self.text = text

    def __eq__(self, other: object) -> bool:
        return isinstance(other, XPath) and self.text == other.text

    def __hash__(self) -> int:
        return hash(("xp", self.text))


Value = StrVal | BoolVal | IntVal | DoubleVal | TemporalVal | YearMonth | DayTime | AnyUri | Hex | Base64Val | Rfc822 | X500 | Dns | Ip | XPath


def text_of(value: Value) -> str | None:
    if isinstance(value, (StrVal, AnyUri)):
        return value.text
    return None


def canonical_uri(uri: str) -> str:
    kind = type_from_uri(uri)
    if kind in (Type.DAY_TIME_DURATION, Type.YEAR_MONTH_DURATION):
        canonical = kind.uri()
        return uri if canonical is None else canonical
    return uri


def parse(kind: Type, lexical: str) -> Value | None:
    trimmed = lexical.strip()
    if kind is Type.STRING:
        return StrVal(lexical)
    if kind is Type.BOOLEAN:
        if trimmed in ("true", "1"):
            return BoolVal(True)
        if trimmed in ("false", "0"):
            return BoolVal(False)
        return None
    if kind is Type.INTEGER:
        integer = _parse_integer(trimmed)
        return None if integer is None else IntVal(integer)
    if kind is Type.DOUBLE:
        parsed = _parse_double(trimmed)
        return None if parsed is None else DoubleVal(parsed)
    if kind is Type.DATE:
        temporal = _parse_temporal(trimmed, Shape.DATE)
        return None if temporal is None else TemporalVal(temporal)
    if kind is Type.TIME:
        temporal = _parse_temporal(trimmed, Shape.TIME)
        return None if temporal is None else TemporalVal(temporal)
    if kind is Type.DATE_TIME:
        temporal = _parse_temporal(trimmed, Shape.DATE_TIME)
        return None if temporal is None else TemporalVal(temporal)
    if kind is Type.YEAR_MONTH_DURATION:
        months = _parse_year_month(trimmed)
        return None if months is None else YearMonth(months)
    if kind is Type.DAY_TIME_DURATION:
        seconds = _parse_day_time(trimmed)
        return None if seconds is None else DayTime(seconds)
    if kind is Type.ANY_URI:
        return AnyUri(trimmed)
    if kind is Type.HEX_BINARY:
        data = _parse_hex(trimmed)
        return None if data is None else Hex(data)
    if kind is Type.BASE64_BINARY:
        data = _parse_base64(lexical)
        return None if data is None else Base64Val(data)
    if kind is Type.RFC822_NAME:
        return _parse_rfc822(trimmed)
    if kind is Type.X500_NAME:
        rdns = _parse_x500(trimmed)
        return None if rdns is None else X500(rdns)
    if kind is Type.DNS_NAME:
        return _parse_dns(trimmed)
    if kind is Type.IP_ADDRESS:
        return _parse_ip(trimmed)
    if kind is Type.XPATH_EXPRESSION:
        return XPath(trimmed)
    return None


def write(kind: Type, value: Value) -> str | None:
    if kind in (Type.STRING, Type.ANY_URI):
        return text_of(value)
    if kind is Type.BOOLEAN:
        return str(value.value).lower() if isinstance(value, BoolVal) else None
    if kind is Type.INTEGER:
        return str(value.value) if isinstance(value, IntVal) else None
    if kind is Type.DOUBLE:
        return write_double(value.value) if isinstance(value, DoubleVal) else None
    if kind in (Type.DATE, Type.TIME, Type.DATE_TIME):
        return write_temporal(value.temporal) if isinstance(value, TemporalVal) else None
    if kind is Type.YEAR_MONTH_DURATION:
        return _write_year_month(value.months) if isinstance(value, YearMonth) else None
    if kind is Type.DAY_TIME_DURATION:
        return write_day_time(value.seconds) if isinstance(value, DayTime) else None
    if kind is Type.HEX_BINARY:
        return _write_hex(value.data) if isinstance(value, Hex) else None
    if kind is Type.BASE64_BINARY:
        return encode_base64(value.data) if isinstance(value, Base64Val) else None
    if kind is Type.RFC822_NAME:
        return value.local + "@" + value.domain if isinstance(value, Rfc822) else None
    if kind is Type.X500_NAME:
        return _write_x500(value.rdns) if isinstance(value, X500) else None
    if kind is Type.DNS_NAME:
        return _write_host_ports(value.host, value.ports) if isinstance(value, Dns) else None
    if kind is Type.IP_ADDRESS:
        return _write_ip(value.address) if isinstance(value, Ip) else None
    if kind is Type.XPATH_EXPRESSION:
        return value.text if isinstance(value, XPath) else None
    return None


def equal(left: Value, right: Value) -> bool:
    if isinstance(left, DoubleVal) and isinstance(right, DoubleVal):
        return (math.isnan(left.value) and math.isnan(right.value)) or left.value == right.value
    if isinstance(left, TemporalVal) and isinstance(right, TemporalVal):
        order = _compare_temporal(left.temporal, right.temporal)
        return order is not None and order == 0
    if isinstance(left, X500) and isinstance(right, X500):
        return x500_equal(left.rdns, right.rdns)
    return left == right


def compare(left: Value, right: Value) -> int | None:
    if isinstance(left, StrVal) and isinstance(right, StrVal):
        if left.text < right.text:
            return -1
        if left.text > right.text:
            return 1
        return 0
    if isinstance(left, IntVal) and isinstance(right, IntVal):
        if left.value < right.value:
            return -1
        if left.value > right.value:
            return 1
        return 0
    if isinstance(left, DoubleVal) and isinstance(right, DoubleVal):
        return _partial_compare(left.value, right.value)
    if isinstance(left, TemporalVal) and isinstance(right, TemporalVal):
        return _compare_temporal(left.temporal, right.temporal)
    if isinstance(left, YearMonth) and isinstance(right, YearMonth):
        if left.months < right.months:
            return -1
        if left.months > right.months:
            return 1
        return 0
    if isinstance(left, DayTime) and isinstance(right, DayTime):
        return _partial_compare(left.seconds, right.seconds)
    return None


def x500_equal(left: list[Rdn], right: list[Rdn]) -> bool:
    if len(left) != len(right):
        return False
    for a, b in zip(left, right):
        if a.attribute != b.attribute or a.value.lower() != b.value.lower():
            return False
    return True


def fits_i128(value: int) -> bool:
    return I128_MIN <= value <= I128_MAX


def is_digit(c: str) -> bool:
    return "0" <= c <= "9"


def is_unicode_space(cp: int) -> bool:
    return cp in (0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x20, 0x85, 0xA0, 0x1680, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000) or 0x2000 <= cp <= 0x200A


def trim_unicode(text: str) -> str:
    start = 0
    end = len(text)
    while start < end and is_unicode_space(ord(text[start])):
        start += 1
    while end > start and is_unicode_space(ord(text[end - 1])):
        end -= 1
    return text[start:end]


def js_parse_int(text: str) -> int | None:
    i = 0
    while i < len(text) and is_unicode_space(ord(text[i])):
        i += 1
    sign = 1
    if i < len(text) and text[i] == "-":
        sign = -1
        i += 1
    elif i < len(text) and text[i] == "+":
        i += 1
    start = i
    while i < len(text) and is_digit(text[i]):
        i += 1
    if i == start:
        return None
    try:
        value = sign * int(text[start:i])
    except ValueError:
        return None
    if value > LONG_MAX or value < LONG_MIN:
        return None
    return value


def write_double(v: float) -> str:
    if v == math.inf:
        return "INF"
    if v == -math.inf:
        return "-INF"
    if math.isnan(v):
        return "NaN"
    if v == math.floor(v) and abs(v) < 1e21:
        if v == 0.0:
            return "0.0"
        exact = Decimal.from_float(v).to_integral_value()
        return str(exact) + ".0"
    return js_number(v)


def write_day_time(total: float) -> str:
    sign = "-" if total < 0.0 else ""
    rest = abs(total)
    days = math.floor(rest / 86400.0)
    rest -= days * 86400.0
    hours = math.floor(rest / 3600.0)
    rest -= hours * 3600.0
    minutes = math.floor(rest / 60.0)
    rest -= minutes * 60.0
    return sign + "P" + js_number(days) + "DT" + js_number(hours) + "H" + js_number(minutes) + "M" + js_number(rest) + "S"


def write_temporal(t: Temporal) -> str:
    if abs(t.year) < 1000 and t.year >= 0:
        year = f"{t.year:04d}"
    elif t.year < 0 and t.year > -100:
        raw = str(t.year)
        year = "0" * (4 - len(raw)) + raw
    else:
        year = str(t.year)
    seconds = ("0" if t.second < 10.0 else "") + js_number(t.second)
    date = f"{year}-{t.month:02d}-{t.day:02d}"
    time = f"{t.hour:02d}:{t.minute:02d}:{seconds}"
    if t.shape is Shape.DATE:
        body = date
    elif t.shape is Shape.TIME:
        body = time
    else:
        body = date + "T" + time
    if t.tz is None:
        zone = ""
    elif t.tz == 0:
        zone = "Z"
    else:
        absolute = abs(t.tz)
        zone = f"{'-' if t.tz < 0 else '+'}{absolute // 60:02d}:{absolute % 60:02d}"
    return body + zone


def js_number(v: float) -> str:
    """The plain or scientific form used for a double inside a duration or a time."""
    if math.isnan(v):
        return "NaN"
    if v == math.inf:
        return "Infinity"
    if v == -math.inf:
        return "-Infinity"
    if v == 0.0:
        return "0"
    negative = v < 0
    decimal = Decimal(repr(abs(v))).normalize()
    digits = str(abs(decimal.as_tuple().digits and int("".join(str(d) for d in decimal.as_tuple().digits)) or 0))
    # Decimal.normalize of 0 is 0. Rebuild from the coefficient the way BigDecimal.stripTrailingZeros does.
    sign, coefficient, exponent = Decimal(repr(abs(v))).as_tuple()
    if not coefficient:
        return "0"
    raw = "".join(str(d) for d in coefficient).rstrip("0")
    if not raw:
        raw = "0"
    stripped = len(coefficient) - len(raw)
    scale = -exponent - stripped
    # scale here is BigDecimal.scale after stripTrailingZeros: digits * 10^-scale
    k = len(raw)
    exp = k - 1 - scale
    n = exp + 1
    if k <= n <= 21:
        body = raw + "0" * (n - k)
    elif 0 < n <= 21:
        body = raw[:n] + "." + raw[n:]
    elif -6 < n <= 0:
        body = "0." + "0" * (-n) + raw
    else:
        e = n - 1
        mark = "+" if e >= 0 else "-"
        if k == 1:
            body = raw + "e" + mark + str(abs(e))
        else:
            body = raw[0] + "." + raw[1:] + "e" + mark + str(abs(e))
    return "-" + body if negative else body


def encode_base64(data: bytes) -> str:
    alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    out = []
    i = 0
    while i < len(data):
        remaining = min(3, len(data) - i)
        n = 0
        for j in range(remaining):
            n |= (data[i + j] & 0xFF) << (16 - 8 * j)
        for j in range(4):
            if j <= remaining:
                out.append(chr(alphabet[(n >> (18 - 6 * j)) & 63]))
            else:
                out.append("=")
        i += 3
    return "".join(out)


def div_euclid(a: int, b: int) -> int:
    """Floor division. Every divisor the engine uses is positive."""
    return a // b


def rem_euclid(a: int, b: int) -> int:
    r = a % b
    if r < 0:
        r += abs(b)
    return r


def days_from_civil(year: int, month: int, day: int) -> int:
    y = year - 1 if month <= 2 else year
    era = div_euclid(y, 400)
    yoe = y - era * 400
    mp = (month + 9) % 12
    doy = (153 * mp + 2) // 5 + day - 1
    doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    return era * 146_097 + doe - 719_468


def civil_from_days(days: int) -> tuple[int, int, int]:
    z = days + 719_468
    era = div_euclid(z, 146_097)
    doe = z - era * 146_097
    yoe = (doe - doe // 1460 + doe // 36_524 - doe // 146_096) // 365
    doy = doe - (365 * yoe + yoe // 4 - yoe // 100)
    mp = (5 * doy + 2) // 153
    day = doy - (153 * mp + 2) // 5 + 1
    month = mp + 3 if mp < 10 else mp - 9
    year = yoe + era * 400 + (1 if month <= 2 else 0)
    return year, month, day


def add_months(t: Temporal, months: int) -> Temporal | None:
    try:
        total = _add_exact(_add_exact(_mul_exact(t.year, 12), t.month - 1), months)
    except OverflowError:
        return None
    year = div_euclid(total, 12)
    if abs(year) > MAX_YEAR:
        return None
    month = rem_euclid(total, 12) + 1
    day = min(t.day, _days_in_month(year, month))
    return t.with_date(year, int(month), int(day))


def add_seconds(t: Temporal, seconds: float) -> Temporal | None:
    date = 0.0 if t.shape is Shape.TIME else float(days_from_civil(t.year, t.month, t.day) * 86_400)
    total = date + t.hour * 3600.0 + t.minute * 60.0 + t.second + seconds
    if not math.isfinite(total) or abs(total) > float(MAX_YEAR) * 366.0 * 86_400.0:
        return None
    days = math.floor(total / 86_400.0)
    rest = total - days * 86_400.0
    hour = math.floor(rest / 3600.0)
    rest -= hour * 3600.0
    minute = math.floor(rest / 60.0)
    second = rest - minute * 60.0
    civil = civil_from_days(int(days))
    return Temporal(t.shape, civil[0], civil[1], civil[2], int(hour), int(minute), second, t.tz)


def now_temporal(seconds: int, shape: Shape) -> Temporal:
    days = div_euclid(seconds, 86_400)
    of_day = rem_euclid(seconds, 86_400)
    civil = civil_from_days(days)
    t = Temporal(shape, civil[0], civil[1], civil[2], of_day // 3600, (of_day % 3600) // 60, float(of_day % 60), 0)
    if shape is Shape.DATE:
        return t.with_time(0, 0, 0)
    if shape is Shape.TIME:
        return t.with_date(1970, 1, 1)
    return t


def _add_exact(a: int, b: int) -> int:
    r = a + b
    if r > LONG_MAX or r < LONG_MIN:
        raise OverflowError
    return r


def _mul_exact(a: int, b: int) -> int:
    r = a * b
    if r > LONG_MAX or r < LONG_MIN:
        raise OverflowError
    return r


def _cp_at(text: str, index: int) -> int:
    return ord(text[index]) if index < len(text) else 0


def _cp_before(text: str, index: int) -> int:
    return ord(text[index - 1])


def _all_digits(text: str) -> bool:
    return bool(text) and all(is_digit(c) for c in text)


def _has_space(text: str) -> bool:
    return any(is_unicode_space(ord(c)) for c in text)


def _parse_integer(text: str) -> int | None:
    digits = text[1:] if text.startswith(("+", "-")) else text
    if not _all_digits(digits):
        return None
    body = text[1:] if text.startswith("+") else text
    try:
        value = int(body)
    except ValueError:
        return None
    return value if fits_i128(value) else None


def _parse_double(text: str) -> float | None:
    if text in ("INF", "+INF"):
        return math.inf
    if text == "-INF":
        return -math.inf
    if text == "NaN":
        return math.nan
    body = text[1:] if text.startswith(("+", "-")) else text
    exp_at = _index_of_exponent(body)
    mantissa = body if exp_at < 0 else body[:exp_at]
    exponent = None if exp_at < 0 else body[exp_at + 1:]
    dot = mantissa.find(".")
    if dot < 0:
        mantissa_ok = _all_digits(mantissa)
    else:
        whole = mantissa[:dot]
        fraction = mantissa[dot + 1:]
        mantissa_ok = (_all_digits(whole) and (fraction == "" or _all_digits(fraction))) or (whole == "" and _all_digits(fraction))
    exponent_ok = exponent is None or _all_digits(_strip_sign(exponent))
    if not (mantissa_ok and exponent_ok):
        return None
    try:
        return float(_java_double(text))
    except ValueError:
        return None


def _java_double(text: str) -> str:
    head = text[1:] if text.startswith(("+", "-")) else text
    exp = _index_of_exponent(head)
    absolute = -1 if exp < 0 else exp + (1 if text.startswith(("+", "-")) else 0)
    mantissa = text if absolute < 0 else text[:absolute]
    exponent = "" if absolute < 0 else text[absolute:]
    if mantissa.endswith("."):
        mantissa = mantissa + "0"
    return mantissa + exponent


def _index_of_exponent(body: str) -> int:
    e = body.find("e")
    big = body.find("E")
    if e < 0:
        return big
    if big < 0:
        return e
    return min(e, big)


def _strip_sign(text: str) -> str:
    if text.startswith(("+", "-")):
        return text[1:]
    return text


def _digits_n(text: str, n: int) -> tuple[int, int] | None:
    if len(text) < n:
        return None
    head = text[:n]
    if not _all_digits(head):
        return None
    return int(head), n


def _parse_timezone(text: str) -> list[int | None] | None:
    if text == "":
        return [None]
    if text == "Z":
        return [0]
    if text[0] == "+":
        sign = 1
    elif text[0] == "-":
        sign = -1
    else:
        return None
    taken = _digits_n(text[1:], 2)
    if taken is None:
        return None
    hours, consumed = taken
    rest = text[1 + consumed:]
    if not rest.startswith(":"):
        return None
    taken = _digits_n(rest[1:], 2)
    if taken is None or len(rest) != 1 + taken[1]:
        return None
    minutes = taken[0]
    return [sign * (hours * 60 + minutes)]


def _parse_date_part(text: str) -> tuple[int, int, int, str] | None:
    negative = text.startswith("-")
    rest = text[1:] if negative else text
    year_len = 0
    while year_len < len(rest) and is_digit(rest[year_len]):
        year_len += 1
    if year_len < 4:
        return None
    try:
        year = int(rest[:year_len])
    except ValueError:
        return None
    if year > MAX_YEAR:
        return None
    rest = rest[year_len:]
    if not rest.startswith("-"):
        return None
    taken = _digits_n(rest[1:], 2)
    if taken is None:
        return None
    month, consumed = taken
    rest = rest[1 + consumed:]
    if not rest.startswith("-"):
        return None
    taken = _digits_n(rest[1:], 2)
    if taken is None:
        return None
    day, consumed = taken
    signed = -year if negative else year
    return signed, month, day, rest[1 + consumed:]


def _parse_time_part(text: str) -> tuple[int, int, float, str] | None:
    taken = _digits_n(text, 2)
    if taken is None:
        return None
    hour, consumed = taken
    rest = text[consumed:]
    if not rest.startswith(":"):
        return None
    taken = _digits_n(rest[1:], 2)
    if taken is None:
        return None
    minute, consumed = taken
    rest = rest[1 + consumed:]
    if not rest.startswith(":"):
        return None
    rest = rest[1:]
    if len(rest) < 2 or not _all_digits(rest[:2]):
        return None
    end = 2
    if len(rest) > 2 and rest[2] == ".":
        fraction = 0
        i = 3
        while i < len(rest) and is_digit(rest[i]):
            fraction += 1
            i += 1
        if fraction == 0:
            return None
        end = 3 + fraction
    try:
        second = float(rest[:end])
    except ValueError:
        return None
    return hour, minute, second, rest[end:]


def _parse_temporal(text: str, shape: Shape) -> Temporal | None:
    year, month, day = 1970, 1, 1
    hour, minute, second = 0, 0, 0.0
    if shape is Shape.DATE:
        part = _parse_date_part(text)
        if part is None:
            return None
        year, month, day, rest = part
    elif shape is Shape.TIME:
        part_t = _parse_time_part(text)
        if part_t is None:
            return None
        hour, minute, second, rest = part_t
    else:
        date = _parse_date_part(text)
        if date is None:
            return None
        rest = date[3]
        if not rest.startswith("T"):
            return None
        time = _parse_time_part(rest[1:])
        if time is None:
            return None
        year, month, day = date[0], date[1], date[2]
        hour, minute, second, rest = time
    tz = _parse_timezone(rest)
    if tz is None:
        return None
    if month < 1 or month > 12 or day < 1 or day > 31 or hour > 24 or minute > 59 or second >= 61.0:
        return None
    return Temporal(shape, year, month, day, hour, minute, second, tz[0])


def _parse_year_month(text: str) -> int | None:
    negative = text.startswith("-")
    rest = text[1:] if negative else text
    if not rest.startswith("P"):
        return None
    rest = rest[1:]
    months = 0
    any_unit = False
    for unit, mark, scale in ((0, "Y", 12), (1, "M", 1)):
        n = 0
        while n < len(rest) and is_digit(rest[n]):
            n += 1
        if n > 0 and n < len(rest) and rest[n] == mark:
            try:
                value = int(rest[:n])
                months = _add_exact(months, _mul_exact(value, scale))
            except (OverflowError, ValueError):
                return None
            rest = rest[n + 1:]
            any_unit = True
    if not any_unit or rest:
        return None
    return -months if negative else months


def _parse_day_time(text: str) -> float | None:
    negative = text.startswith("-")
    rest = text[1:] if negative else text
    if not rest.startswith("P"):
        return None
    holder = [rest[1:]]
    seconds = [0.0]
    any_unit = [False]
    if not _take_duration(holder, "D", 86400.0, False, seconds, any_unit):
        return None
    if holder[0].startswith("T"):
        if len(holder[0]) == 1:
            return None
        holder[0] = holder[0][1:]
        if (
            not _take_duration(holder, "H", 3600.0, False, seconds, any_unit)
            or not _take_duration(holder, "M", 60.0, False, seconds, any_unit)
            or not _take_duration(holder, "S", 1.0, True, seconds, any_unit)
        ):
            return None
    if not any_unit[0] or holder[0]:
        return None
    return -seconds[0] if negative else seconds[0]


def _take_duration(rest: list[str], unit: str, scale: float, fraction: bool, seconds: list[float], any_unit: list[bool]) -> bool:
    s = rest[0]
    n = 0
    while n < len(s) and is_digit(s[n]):
        n += 1
    if n == 0:
        return True
    end = n
    if fraction and n < len(s) and s[n] == ".":
        f = 0
        i = n + 1
        while i < len(s) and is_digit(s[i]):
            f += 1
            i += 1
        if f == 0:
            return True
        end = n + 1 + f
    if end >= len(s) or s[end] != unit:
        return True
    try:
        value = float(s[:end]) if fraction else float(int(s[:end]))
    except ValueError:
        return False
    seconds[0] += value * scale
    any_unit[0] = True
    rest[0] = s[end + 1:]
    return True


def _parse_hex(text: str) -> bytes | None:
    if len(text) % 2 != 0:
        return None
    out = bytearray(len(text) // 2)
    for i in range(len(out)):
        try:
            hi = int(text[i * 2], 16)
            lo = int(text[i * 2 + 1], 16)
        except ValueError:
            return None
        out[i] = (hi << 4) | lo
    return bytes(out)


def _parse_base64(lexical: str) -> bytes | None:
    stripped = "".join(ch for ch in lexical if not is_unicode_space(ord(ch)))
    try:
        raw = stripped.encode("ascii")
    except UnicodeEncodeError:
        return None
    if len(stripped) != len(raw) or len(raw) % 4 != 0:
        return None
    body_len = 0
    for i in range(len(raw) - 1, -1, -1):
        if raw[i] != ord("="):
            body_len = i + 1
            break
    if len(raw) - body_len > 2:
        return None
    out = bytearray(body_len * 3 // 4)
    written = 0
    buffer = 0
    bits = 0
    for i in range(body_len):
        sextet = _sextet(raw[i])
        if sextet is None:
            return None
        buffer = (buffer << 6) | sextet
        bits += 6
        if bits >= 8:
            bits -= 8
            out[written] = (buffer >> bits) & 0xFF
            written += 1
            buffer &= (1 << bits) - 1
    if written != len(out):
        return bytes(out[:written])
    return bytes(out)


def _sextet(b: int) -> int | None:
    if 65 <= b <= 90:
        return b - 65
    if 97 <= b <= 122:
        return b - 97 + 26
    if 48 <= b <= 57:
        return b - 48 + 52
    if b == 43:
        return 62
    if b == 47:
        return 63
    return None


def _has_space_or_at(text: str) -> bool:
    return any(ord(c) == 64 or is_unicode_space(ord(c)) for c in text)


def _parse_rfc822(text: str) -> Rfc822 | None:
    at = text.rfind("@")
    if at <= 0 or at == len(text) - 1:
        return None
    local = text[:at]
    domain = text[at + 1:]
    if _has_space_or_at(local) or _has_space_or_at(domain):
        return None
    return Rfc822(local, domain.lower())


def _parse_x500(text: str) -> list[Rdn] | None:
    if text == "":
        return None
    parts: list[str] = []
    current: list[str] = []
    escaped = False
    quoted = False
    for ch in text:
        cp = ord(ch)
        if escaped:
            escaped = False
        elif cp == 92:
            escaped = True
        elif cp == 34:
            quoted = not quoted
        elif cp == 44 and not quoted:
            parts.append("".join(current))
            current = []
            continue
        current.append(ch)
    parts.append("".join(current))
    rdns = []
    for part in parts:
        piece = part.strip()
        equals = piece.find("=")
        if equals <= 0:
            return None
        rdns.append(Rdn(piece[:equals].strip().lower(), piece[equals + 1:].strip()))
    return rdns


def _parse_ports(text: str) -> Ports | None:
    if text == "":
        return Ports(None, None)
    dash = text.find("-")
    if dash < 0:
        single = js_parse_int(text)
        if single is None:
            return None
        return Ports(single, single)
    left = text[:dash]
    right = text[dash + 1:]
    low = None if left == "" else js_parse_int(left)
    high = None if right == "" else js_parse_int(right)
    return Ports(low, high)


def _parse_dns(text: str) -> Dns | None:
    colon = text.find(":")
    host = text if colon < 0 else text[:colon]
    ports = "" if colon < 0 else text[colon + 1:]
    if host == "" or _has_space(host):
        return None
    parsed = _parse_ports(ports)
    if parsed is None:
        return None
    return Dns(host.lower(), parsed)


def _parse_ip(text: str) -> Ip | None:
    if text == "":
        return None
    if text.startswith("["):
        close = text.find("]")
        if close < 0:
            return None
        address = text[1:close]
        rest = text[close + 1:]
    else:
        colon = text.find(":")
        if colon < 0:
            address = text
            rest = ""
        else:
            address = text[:colon]
            rest = text[colon:]
    mask = None
    slash = address.find("/")
    if slash >= 0:
        mask = address[slash + 1:]
        address = address[:slash]
    port_text = rest[1:] if rest.startswith(":") else rest
    ports = _parse_ports(port_text)
    if ports is None:
        return None
    return Ip(IpAddress(address.lower(), mask, ports))


def _write_year_month(months: int) -> str | None:
    if months == LONG_MIN:
        return None
    sign = "-" if months < 0 else ""
    absolute = abs(months)
    return sign + "P" + str(absolute // 12) + "Y" + str(absolute % 12) + "M"


def _write_hex(data: bytes) -> str:
    return "".join(f"{b:02X}" for b in data)


def _write_x500(rdns: list[Rdn]) -> str:
    return ",".join(rdn.attribute.upper() + "=" + rdn.value for rdn in rdns)


def _write_ip(ip: IpAddress) -> str:
    if ip.mask:
        return ip.address + "/" + ip.mask
    return ip.address


def _write_host_ports(host: str, ports: Ports) -> str:
    if ports.low is None and ports.high is None:
        return host
    low = "" if ports.low is None else str(ports.low)
    if ports.low == ports.high:
        return host + ":" + low
    high = "" if ports.high is None else str(ports.high)
    return host + ":" + low + "-" + high


def _partial_compare(x: float, y: float) -> int | None:
    if math.isnan(x) or math.isnan(y):
        return None
    if x < y:
        return -1
    if x > y:
        return 1
    return 0


def _instant(t: Temporal, assumed: int) -> float:
    seconds = 0.0
    if t.shape is not Shape.TIME:
        seconds += float(days_from_civil(t.year, t.month, t.day) * 86_400)
    seconds += t.hour * 3600.0 + t.minute * 60.0 + t.second
    zone = assumed if t.tz is None else t.tz
    seconds -= float(zone) * 60.0
    return seconds


def _compare_temporal(a: Temporal, b: Temporal) -> int | None:
    if (a.tz is None) == (b.tz is None):
        return _partial_compare(_instant(a, 0), _instant(b, 0))
    east = _partial_compare(_instant(a, 14 * 60), _instant(b, 14 * 60))
    west = _partial_compare(_instant(a, -14 * 60), _instant(b, -14 * 60))
    if east is None or west is None or east != west:
        return None
    return east


def _days_in_month(year: int, month: int) -> int:
    lengths = (31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)
    leap = (year % 4 == 0 and year % 100 != 0) or year % 400 == 0
    if month == 2 and leap:
        return 29
    index = int(month) - 1
    if index < 0:
        index = 0
    elif index > 11:
        index = 11
    return lengths[index]
