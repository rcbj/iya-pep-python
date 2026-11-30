# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""Who decides."""

from enum import Enum

from iya_pep.errors import PepException


class Mode(Enum):
    CENTRAL = "central"
    LOCAL = "local"

    def as_string(self) -> str:
        return self.value

    @staticmethod
    def parse(text: str) -> "Mode":
        if text == "central":
            return Mode.CENTRAL
        if text == "local":
            return Mode.LOCAL
        raise PepException("config", 'pep.mode is "' + text + '"; it must be central or local')
