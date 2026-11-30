# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""JSON with insertion-order objects and compact text, as the Java mapper writes it."""

from __future__ import annotations

import json
from copy import deepcopy


def dumps(value) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def loads(text: str | None):
    if text is None or text == "":
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return None


def text_field(node, field: str) -> str:
    if not isinstance(node, dict):
        return ""
    value = node.get(field)
    return value if isinstance(value, str) else ""


def is_object(value) -> bool:
    return isinstance(value, dict)


def is_array(value) -> bool:
    return isinstance(value, list)


def is_text(value) -> bool:
    return isinstance(value, str)


def is_bool(value) -> bool:
    return isinstance(value, bool)


def is_integral(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def is_number(value) -> bool:
    return is_integral(value) or isinstance(value, float)


def copy(value):
    return deepcopy(value)
