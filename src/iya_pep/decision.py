# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The decision. A Permit is the only yes. A Deny and an Unavailable are both a no."""

from enum import Enum

from iya_pep.obligation import Obligation, copy_obligation


class Kind(Enum):
    PERMIT = "PERMIT"
    DENY = "DENY"
    UNAVAILABLE = "UNAVAILABLE"

    def __str__(self) -> str:
        return self.name


class Decision:
    def __init__(self, kind: Kind, why: str, obligations: list[Obligation], advice: list[Obligation]) -> None:
        self._kind = kind
        self._why = "" if why is None else why
        self._obligations = list(obligations or [])
        self._advice = list(advice or [])

    @staticmethod
    def permit(obligations: list[Obligation] | None, advice: list[Obligation] | None) -> "Decision":
        return Decision(Kind.PERMIT, "", obligations or [], advice or [])

    @staticmethod
    def deny(why: str) -> "Decision":
        return Decision(Kind.DENY, why, [], [])

    @staticmethod
    def unavailable(why: str) -> "Decision":
        return Decision(Kind.UNAVAILABLE, why, [], [])

    def kind(self) -> Kind:
        return self._kind

    def why(self) -> str:
        return self._why

    def obligations(self) -> list[Obligation]:
        return list(self._obligations)

    def advice(self) -> list[Obligation]:
        return list(self._advice)

    def is_permit(self) -> bool:
        return self._kind is Kind.PERMIT

    def http_status(self) -> int:
        return 200 if self.is_permit() else 403

    def copy(self) -> "Decision":
        if self._kind is not Kind.PERMIT:
            return self
        return Decision.permit([copy_obligation(item) for item in self._obligations], [copy_obligation(item) for item in self._advice])

    def __eq__(self, other: object) -> bool:
        return (
            isinstance(other, Decision)
            and self._kind is other._kind
            and self._why == other._why
            and self._obligations == other._obligations
            and self._advice == other._advice
        )

    def __str__(self) -> str:
        if self._kind is Kind.PERMIT:
            return "Permit{obligations=" + str(self._obligations) + ", advice=" + str(self._advice) + "}"
        return str(self._kind) + "{why=" + self._why + "}"
