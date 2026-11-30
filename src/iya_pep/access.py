# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""What the subject wants to do, to what."""


class Access:
    def __init__(self, action: str | None = "", resource_type: str | None = "", resource_id: str | None = "") -> None:
        self.action = "" if action is None else action
        self.resource_type = "" if resource_type is None else resource_type
        self.resource_id = "" if resource_id is None else resource_id
        self.action_properties: dict = {}
        self.resource_properties: dict = {}
        self.context: dict = {}

    @staticmethod
    def of(action: str | None, resource_type: str | None, resource_id: str | None) -> "Access":
        return Access(action, resource_type, resource_id)
