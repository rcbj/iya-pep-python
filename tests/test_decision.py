# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT

from iya_pep.access import Access
from iya_pep.bodies import evaluation_body
from iya_pep.decision import Decision
from iya_pep.subject import Subject


def test_a_permit_is_200_and_everything_else_403():
    assert Decision.permit([], []).http_status() == 200
    assert Decision.deny("no").http_status() == 403
    assert Decision.unavailable("down").http_status() == 403
    assert Decision.deny("no").is_permit() is False


def test_the_body_carries_the_bound_application_and_no_empty_properties():
    access = Access.of("read", "document", "42")
    access.context["application"] = "someone-else"
    access.context["ip"] = "10.0.0.1"
    body = evaluation_body(Subject.user("alice", {}), access, "app-a", ["step-up"])
    assert body["context"]["application"] == "app-a"
    assert body["context"]["ip"] == "10.0.0.1"
    assert body["context"]["supported_obligations"] == ["step-up"]
    assert "properties" not in body["subject"]
    assert body["action"]["name"] == "read"
    assert "properties" not in body["action"]
