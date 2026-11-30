# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""Whether the host's signal stream can carry pep-policies-changed."""

from enum import Enum


class EventStream(Enum):
    NONE = "none"
    REQUESTED = "requested"
    EXCLUDED = "excluded"
    DOWN = "down"

    def as_string(self) -> str:
        return self.value
