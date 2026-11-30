# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT

import xml.etree.ElementTree as ET

from iya_pep.engine.model import Designator, Names
from iya_pep.local import pip_query, read_pip_answer

PIP_NS = "urn:sts:xacml:pip:1.0"
XACML_NS = "urn:oasis:names:tc:xacml:3.0:core:schema:wd-17"


def test_the_pip_query_escapes_and_names_each_designator():
    designator = Designator(Names.ACCESS_SUBJECT, "dept", Names.STRING, None)
    query = pip_query("a<b", True, [designator])
    assert "a&lt;b" in query
    assert "subject-kind" in query
    assert 'AttributeId="dept"' in query
    ET.fromstring(query.encode("utf-8"))


def test_a_pip_answer_is_read_by_designator_and_garbage_is_nothing():
    text = (
        '<PIPResponse xmlns="' + PIP_NS + '"><Attributes xmlns="' + XACML_NS
        + '" Category="' + Names.ACCESS_SUBJECT + '"><Attribute AttributeId="dept" IncludeInResult="false">'
        + '<AttributeValue DataType="' + Names.STRING + '">eng</AttributeValue>'
        + '<AttributeValue DataType="' + Names.STRING + '">ops</AttributeValue>'
        + "</Attribute></Attributes></PIPResponse>"
    )
    designator = Designator(Names.ACCESS_SUBJECT, "dept", Names.STRING, None)
    answers = read_pip_answer(text)
    assert len(answers.resolve(designator)) == 2
    assert read_pip_answer("<nope").resolve(designator) is None
