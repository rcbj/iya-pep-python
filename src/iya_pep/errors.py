# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""An error the package reports. ``code`` is config, transport, refused, or policy."""


class PepException(Exception):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(code + ": " + detail)
        self._code = code
        self._detail = detail

    def code(self) -> str:
        return self._code

    def detail(self) -> str:
        return self._detail
