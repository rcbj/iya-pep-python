# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT

import json

from iya_pep.authzen import (
    BASE64BINARY,
    BOOLEAN,
    DATETIME,
    DAYTIME_DURATION,
    INTEGER,
    IPADDRESS,
    RFC822NAME,
    X500NAME,
    YEARMONTH_DURATION,
    keys_in_js_order,
    lexical,
    lexically_valid,
    number_text,
)
from iya_pep.engine.model import Names


def test_numbers_read_as_javascript_writes_them():
    assert number_text(1.0) == "1"
    assert number_text(1.5) == "1.5"
    assert number_text(-0.25) == "-0.25"
    assert number_text(1e21) == "1e+21"
    assert number_text(1e20) == "100000000000000000000"
    assert number_text(1.5e-7) == "1.5e-7"
    assert number_text(0.000001) == "0.000001"
    assert number_text(123.456) == "123.456"
    assert lexical(INTEGER, json.loads("3.0")) == "3"
    assert lexical(INTEGER, json.loads("1.5")) is None
    assert lexical(INTEGER, json.loads("9007199254740993")) is None
    assert lexical(Names.STRING, json.loads("3")) is None
    assert lexical(BOOLEAN, json.loads("true")) == "true"


def test_keys_follow_object_keys_order():
    value = json.loads('{"b":1,"10":1,"a":1,"2":1,"01":1}')
    assert keys_in_js_order(value) == ["2", "10", "b", "a", "01"]


def test_lexical_forms_parse_by_the_engines_rules():
    assert lexically_valid(DATETIME, "2026-01-02T03:04:05Z") is True
    assert lexically_valid(DATETIME, "2026-13-02T03:04:05Z") is False
    assert lexically_valid(DAYTIME_DURATION, "P1DT2H") is True
    assert lexically_valid(DAYTIME_DURATION, "P1DT") is False
    assert lexically_valid(YEARMONTH_DURATION, "-P1Y2M") is True
    assert lexically_valid(YEARMONTH_DURATION, "P") is False
    assert lexically_valid(BASE64BINARY, "AAA=") is True
    assert lexically_valid(BASE64BINARY, "A===") is False
    assert lexically_valid(IPADDRESS, "[::1]:443") is True
    assert lexically_valid(IPADDRESS, "[::1") is False
    assert lexically_valid(X500NAME, "cn=a\\,b,o=x") is True
    assert lexically_valid(X500NAME, "=a") is False
    assert lexically_valid(RFC822NAME, "a@example.com") is True
    assert lexically_valid(RFC822NAME, "a@") is False
