# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""XML Schema regular expressions, anchored, with the four name-character escapes."""

from __future__ import annotations

import re


def compile_xsd(pattern: str) -> re.Pattern[str] | None:
    if _has_class_subtraction(pattern):
        return None
    translated = ["^(?:"]
    i = 0
    length = len(pattern)
    while i < length:
        c = pattern[i]
        if c != "\\":
            translated.append(c)
            i += 1
            continue
        if i + 1 >= length:
            translated.append("\\")
            break
        i += 1
        other = pattern[i]
        i += 1
        if other == "i":
            translated.append("[A-Za-z_:]")
        elif other == "I":
            translated.append("[^A-Za-z_:]")
        elif other == "c":
            translated.append(r"[A-Za-z0-9_:\.\-]")
        elif other == "C":
            translated.append(r"[^A-Za-z0-9_:\.\-]")
        else:
            translated.append("\\")
            translated.append(other)
    translated.append(")$")
    try:
        return re.compile("".join(translated), re.ASCII)
    except re.error:
        return None


def matches(pattern: re.Pattern[str], subject: str) -> bool:
    return pattern.fullmatch(subject) is not None


def _has_class_subtraction(pattern: str) -> bool:
    start = 0
    while start < len(pattern):
        if pattern[start] != "[":
            start += 1
            continue
        end = pattern.find("]", start + 1)
        if end < 0:
            end = len(pattern)
        if "-[" in pattern[start + 1:end]:
            return True
        start += 1
    return False
