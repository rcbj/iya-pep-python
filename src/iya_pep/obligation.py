# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""An obligation or a piece of advice the host application must act on."""

from iya_pep.jsonutil import copy


class Obligation:
    def __init__(self, obligation_id: str | None, kind: str | None, properties: dict | None) -> None:
        self.id = "" if obligation_id is None else obligation_id
        self.kind = "" if kind is None else kind
        self.properties = {} if properties is None else properties

    def __eq__(self, other: object) -> bool:
        return (
            isinstance(other, Obligation)
            and self.id == other.id
            and self.kind == other.kind
            and self.properties == other.properties
        )

    def __hash__(self) -> int:
        return hash((self.id, self.kind, dumps_stable(self.properties)))

    def __str__(self) -> str:
        from iya_pep.jsonutil import dumps
        return "Obligation{id=" + self.id + ", kind=" + self.kind + ", properties=" + dumps(self.properties) + "}"


def dumps_stable(value) -> str:
    from iya_pep.jsonutil import dumps
    return dumps(value)


def copy_obligation(obligation: Obligation) -> Obligation:
    return Obligation(obligation.id, obligation.kind, copy(obligation.properties))
