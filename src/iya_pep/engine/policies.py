# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""A compiled set of policies: the root and everything it references."""

from __future__ import annotations

from datetime import datetime, timezone

from iya_pep.engine.compile import compile_documents
from iya_pep.engine.evaluate import evaluate
from iya_pep.engine.model import Designator, EngineResponse, NoResolver, PolicyDocument, Request, Resolver
from iya_pep.engine.tree import Tree


class Policies:
    def __init__(self, tree: Tree, documents: int) -> None:
        self.tree = tree
        self._documents = documents

    @staticmethod
    def compile(rows: list[PolicyDocument]) -> "Policies":
        return Policies(compile_documents(rows), len(rows))

    def evaluate(self, request: Request, now: datetime, resolver: Resolver | None = None) -> EngineResponse:
        if resolver is None:
            resolver = NoResolver()
        return evaluate(self.tree, request, unix_seconds(now), resolver)

    def designators(self, category: str) -> list[Designator]:
        found = [designator for designator in self.tree.designators if designator.category == category]
        found.sort()
        return found

    def size(self) -> int:
        return self._documents

    def is_empty(self) -> bool:
        return self.size() == 0


def unix_seconds(now: datetime | int) -> int:
    """Signed unix seconds, sub-second part dropped toward zero."""
    if isinstance(now, int) and not isinstance(now, bool):
        return now
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    delta = now - datetime(1970, 1, 1, tzinfo=timezone.utc)
    epoch = delta.days * 86400 + delta.seconds
    if epoch >= 0 or delta.microseconds == 0:
        return epoch
    return epoch + 1
