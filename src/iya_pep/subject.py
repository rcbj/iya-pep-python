# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""Who is asking. The host builds the claims map from its own sign-in."""


class Subject:
    def __init__(self) -> None:
        self.kind = ""
        self.id = ""
        self.properties: dict = {}

    @staticmethod
    def user(subject_id: str | None, properties: dict | None = None) -> "Subject":
        subject = Subject()
        subject.kind = "user"
        subject.id = "" if subject_id is None else subject_id
        if properties is not None:
            subject.properties = properties
        return subject
