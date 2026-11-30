# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""XML Schema regular expressions, translated for the `regex` module.

- **An XML Schema regex is anchored**: `bc` matches `bc` and not `abcd`.
  The pattern is wrapped as `^(?:...)$` and matched with `fullmatch`, so a
  top-level alternation cannot escape the anchors.
- **It is Unicode**, as Rust's `regex` crate is: `\\d`, `\\w` and `\\s` match
  Unicode digits, word characters and spaces, and `\\p{..}` / `\\P{..}` name
  Unicode general categories, scripts and properties. The standard `re`
  module has no `\\p{..}` at all, which is why this uses the `regex` module
  rather than carrying Unicode tables of its own.
- `\\i`, `\\I`, `\\c` and `\\C` (XML name characters) become ASCII classes,
  as in the reference engine.
- **What Rust's engine cannot compile is refused** rather than approximated:
  character class subtraction (`[a-z-[aeiou]]`), backreferences (`\\1`,
  `(?P=x)`, `\\g<x>`, `\\k<x>`), lookaround, atomic groups, possessive
  quantifiers, conditionals, recursion and fuzzy matching. A refused pattern
  makes the function Indeterminate, exactly as in Rust.
- **A match is bounded in time.** Rust's engine is linear; the `regex` module
  backtracks, so a pattern such as `(a|a)*b` could otherwise hold a request
  for ever. A match that runs past `MATCH_TIMEOUT_SECONDS` raises
  `RegexTimeout`, which the engine turns into an Indeterminate.
"""

from __future__ import annotations

import regex

# How long one match may run, in seconds, before it is abandoned.
MATCH_TIMEOUT_SECONDS = 1.0

# Inline flags both engines know: `(?i)`, `(?i:...)`, `(?-i)`.
_FLAG_CHARS = set("imsx-")


class RegexTimeout(Exception):
    """A match ran past its time bound."""


def compile_xsd(pattern: str) -> regex.Pattern | None:
    if _has_class_subtraction(pattern) or _refused(pattern):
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
        return regex.compile("".join(translated), regex.V0)
    except (regex.error, ValueError, OverflowError, RecursionError):
        return None


def matches(pattern: regex.Pattern, subject: str, timeout: float = MATCH_TIMEOUT_SECONDS) -> bool:
    try:
        return pattern.fullmatch(subject, timeout=timeout) is not None
    except TimeoutError:
        raise RegexTimeout("the regular expression ran past " + str(timeout) + " seconds") from None


def _refused(pattern: str) -> bool:
    """True for a construct Rust's `regex` crate cannot compile and the `regex` module can."""
    i = 0
    length = len(pattern)
    in_class = False
    after_quantifier = False
    while i < length:
        c = pattern[i]
        if c == "\\":
            other = pattern[i + 1] if i + 1 < length else ""
            # A backreference (inside a class, an octal escape, which Rust refuses
            # as well), a named backreference or subroutine call, \K and \G.
            if other.isdigit() or other in ("g", "k", "K", "G"):
                return True
            i += 2
            # `\p{L}`, `\P{Lu}`, `\x{e9}`: the braces belong to the escape.
            if other in ("p", "P", "x") and i < length and pattern[i] == "{":
                close = pattern.find("}", i)
                if close < 0:
                    return True
                i = close + 1
            after_quantifier = False
            continue
        if in_class:
            if c == "]":
                in_class = False
            i += 1
            continue
        if c == "[":
            in_class = True
            i += 1
            if i < length and pattern[i] == "^":
                i += 1
            # A closing bracket first in a class is a literal.
            if i < length and pattern[i] == "]":
                i += 1
            after_quantifier = False
            continue
        if c == "(" and i + 1 < length and pattern[i + 1] == "?":
            end = _group_opening_end(pattern, i + 2)
            if end is None:
                return True
            i = end
            after_quantifier = False
            continue
        if c == "{":
            end = _repetition_end(pattern, i + 1)
            if end is None:
                return True
            i = end
            after_quantifier = True
            continue
        if c in "*+?":
            if after_quantifier and c == "+":
                # A possessive quantifier: `a*+`, `a++`, `a?+`, `a{2}+`.
                return True
            # `a*?` is lazy, which both engines know; it stays a quantifier, so
            # a `+` after it is refused too.
            after_quantifier = True
            i += 1
            continue
        after_quantifier = False
        i += 1
    return False


def _group_opening_end(pattern: str, i: int) -> int | None:
    """The index after an allowed `(?...` opening, or None when it is refused.

    Allowed: `(?:`, a named group `(?P<name>` or `(?<name>`, and inline flags
    `(?i)` / `(?i:`. Everything else that starts `(?` is lookaround, an
    atomic group, a conditional, recursion, a named backreference or a
    comment, none of which Rust compiles.
    """
    length = len(pattern)
    if i >= length:
        return None
    c = pattern[i]
    if c == ":":
        return i + 1
    if c == "P" and i + 1 < length and pattern[i + 1] == "<":
        i += 1
        c = "<"
    if c == "<":
        start = i + 1
        end = start
        while end < length and (pattern[end].isalnum() or pattern[end] == "_"):
            end += 1
        if end == start or end >= length or pattern[end] != ">" or pattern[start].isdigit():
            return None
        return end + 1
    end = i
    while end < length and pattern[end] in _FLAG_CHARS:
        end += 1
    if end == i or end >= length or pattern[end] not in ":)":
        return None
    return end + 1


def _repetition_end(pattern: str, i: int) -> int | None:
    """The index after `{n}`, `{n,}` or `{n,m}`, or None for anything else."""
    length = len(pattern)
    start = i
    while i < length and pattern[i].isdigit():
        i += 1
    if i == start:
        return None
    if i < length and pattern[i] == ",":
        i += 1
        while i < length and pattern[i].isdigit():
            i += 1
    if i >= length or pattern[i] != "}":
        return None
    return i + 1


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
