# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""XML Schema regular expressions: anchored, Unicode, and refusing what Rust's engine refuses."""

import pytest

from iya_pep.engine.xsd_regex import compile_xsd, matches


def _match(pattern: str, subject: str) -> bool:
    compiled = compile_xsd(pattern)
    assert compiled is not None, pattern
    return matches(compiled, subject)


def test_anchored_and_translated():
    # The counterpart of Rust's xsd_regex::tests::anchored_and_translated.
    assert _match("bc", "bc") and not _match("bc", "abcd")
    assert not _match("a|b", "ab")
    assert _match(r"\i\c*", "x-1")
    assert compile_xsd("[a-z-[aeiou]]") is None


def test_unicode_categories_compile_and_match():
    assert _match(r"\p{L}+", "héllo")
    assert _match(r"\p{Lu}\p{Ll}*", "Élan")
    assert not _match(r"\p{Lu}", "é")
    assert _match(r"\P{L}+", "123")
    assert _match(r"\p{Nd}", "٣")


def test_digit_and_word_are_unicode():
    assert _match(r"\d", "٣")
    assert _match(r"\w+", "café")
    assert _match(r"\s", " ")


@pytest.mark.parametrize(
    "pattern",
    [
        r"(a)\1",
        r"(?P<x>a)(?P=x)",
        r"(?P<x>a)\g<x>",
        r"(?P<x>a)\k<x>",
        r"(?=a)a",
        r"(?!b)a",
        r"(?<=a)b",
        r"(?<!a)b",
        r"(?>a+)b",
        r"a*+",
        r"a++b",
        r"(a){e<=1}",
        r"(?(1)a|b)",
        r"(?R)",
    ],
)
def test_backreferences_lookaround_and_other_backtracking_constructs_are_refused(pattern):
    assert compile_xsd(pattern) is None


@pytest.mark.parametrize(
    "pattern",
    [r"[(?=]a", r"\(\?=a\)", r"a{2,3}", r"(?:ab)+", r"\p{L}{2}", r"(?i)ab", r"(?P<n>a)b", r"a*?b"],
)
def test_lookalikes_are_not_refused(pattern):
    assert compile_xsd(pattern) is not None


def test_a_runaway_match_is_bounded():
    from iya_pep.engine.xsd_regex import RegexTimeout

    # Exponential for a backtracking engine; linear for Rust's.
    compiled = compile_xsd(r"(a|aa)+\d")
    assert compiled is not None
    with pytest.raises(RegexTimeout):
        matches(compiled, "a" * 60, timeout=0.05)


def _regex_policy(pattern: str) -> str:
    from iya_pep.engine.model import Names

    ns = 'xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17"'
    f = "urn:oasis:names:tc:xacml:1.0:function:"
    return (
        "<Policy " + ns + ' PolicyId="re" RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-overrides">'
        + '<Rule RuleId="r" Effect="Permit"><Condition><Apply FunctionId="' + f + 'string-regexp-match">'
        + '<AttributeValue DataType="' + Names.STRING + '">' + pattern + "</AttributeValue>"
        + '<Apply FunctionId="' + f + 'string-one-and-only">'
        + '<AttributeDesignator Category="' + Names.ACCESS_SUBJECT + '" AttributeId="subject-id" DataType="'
        + Names.STRING + '" MustBePresent="true"/></Apply></Apply></Condition></Rule></Policy>'
    )


def _decide(pattern: str, subject: str):
    from datetime import datetime, timezone

    from iya_pep.engine.model import (
        Attribute, AttributeValue, Category, Names, NoResolver, PolicyDocument, Request,
    )
    from iya_pep.engine.policies import Policies

    policies = Policies.compile([PolicyDocument("re", "Policy", "1.0", True, _regex_policy(pattern))])
    request = Request(False, False, [Category(Names.ACCESS_SUBJECT, False, [
        Attribute("subject-id", None, False, [AttributeValue.string(subject)]),
    ])])
    return policies.evaluate(request, datetime(1970, 1, 1, tzinfo=timezone.utc), NoResolver()).decision


def test_string_regexp_match_is_unicode_in_a_policy():
    from iya_pep.engine.model import EngineDecision

    assert _decide(r"\p{L}+", "José") is EngineDecision.PERMIT
    assert _decide(r"\d+", "٣٤") is EngineDecision.PERMIT


def test_a_refused_pattern_in_a_policy_is_indeterminate():
    from iya_pep.engine.model import EngineDecision

    assert _decide(r"(a)\1", "aa") is EngineDecision.INDETERMINATE
    assert _decide(r"(?=a)a", "a") is EngineDecision.INDETERMINATE
