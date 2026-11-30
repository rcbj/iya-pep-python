# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""Skip children whose target cannot match the request."""

from __future__ import annotations

from collections.abc import Callable

from iya_pep.engine.functions import Bag, DesignatorExpr, Kind, Literal
from iya_pep.engine.model import Indet, Type
from iya_pep.engine import values as V

Bags = Callable[[int], Bag]


def _key_of(value) -> tuple | None:
    if isinstance(value, V.StrVal):
        return (1, value.text)
    if isinstance(value, V.AnyUri):
        return (2, value.text)
    if isinstance(value, V.IntVal):
        return (3, value.value)
    if isinstance(value, V.BoolVal):
        return (4, value.value)
    return None


def _keys_of(target: list) -> tuple[int, list] | None:
    for any_of in target:
        designator = None
        keys: list = []
        keyed = True
        for all_of in any_of:
            ident = None
            key = None
            for match in all_of:
                if match.func.kind is not Kind.EQUAL:
                    continue
                type_ = match.func.type
                if type_ not in (Type.STRING, Type.ANY_URI, Type.INTEGER, Type.BOOLEAN):
                    continue
                if not isinstance(match.attribute, DesignatorExpr) or match.attribute.must_be_present:
                    continue
                if not isinstance(match.literal, Literal) or not match.literal.bag.values:
                    continue
                key = _key_of(match.literal.bag.values[0])
                if key is None:
                    continue
                ident = match.attribute.id
                break
            if ident is None:
                keyed = False
                break
            if designator is None:
                designator = ident
            elif designator != ident:
                keyed = False
                break
            keys.append(key)
        if keyed and designator is not None:
            return designator, keys
    return None


class _Group:
    def __init__(self, designator: int) -> None:
        self.designator = designator
        self.by_key: dict[tuple, list[int]] = {}
        self.members: list[int] = []


class TargetIndex:
    def __init__(self, groups: list[_Group], unkeyed: list[int], length: int) -> None:
        self._groups = groups
        self._unkeyed = unkeyed
        self._len = length

    @staticmethod
    def build(targets: list) -> "TargetIndex | None":
        groups: list[_Group] = []
        unkeyed: list[int] = []
        length = len(targets)
        for child, target in enumerate(targets):
            keying = _keys_of(target)
            if keying is None:
                unkeyed.append(child)
                continue
            designator, keys = keying
            group = next((candidate for candidate in groups if candidate.designator == designator), None)
            if group is None:
                group = _Group(designator)
                groups.append(group)
            group.members.append(child)
            for key in keys:
                children = group.by_key.setdefault(key, [])
                if not children or children[-1] != child:
                    children.append(child)
        keyed = sum(len(group.members) for group in groups)
        if keyed < 2:
            return None
        return TargetIndex(groups, unkeyed, length)

    def candidates(self, bags: Bags) -> list[bool]:
        chosen = [False] * self._len
        for child in self._unkeyed:
            chosen[child] = True
        for group in self._groups:
            try:
                bag = bags(group.designator)
                for value in bag.values:
                    key = _key_of(value)
                    if key is None:
                        continue
                    children = group.by_key.get(key)
                    if children is not None:
                        for child in children:
                            chosen[child] = True
            except Indet:
                for child in group.members:
                    chosen[child] = True
        return chosen
