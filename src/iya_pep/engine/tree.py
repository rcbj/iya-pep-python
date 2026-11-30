# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The compiled policy tree."""

from __future__ import annotations

from iya_pep.engine.functions import Expr, Func
from iya_pep.engine.model import Alg, Designator, Effect, Type


class Match:
    def __init__(self, func: Func, literal: Expr, attribute: Expr) -> None:
        self.func = func
        self.literal = literal
        self.attribute = attribute


class AssignmentExpr:
    def __init__(self, attribute_id: str, category: str | None, issuer: str | None, expr: Expr) -> None:
        self.attribute_id = attribute_id
        self.category = category
        self.issuer = issuer
        self.expr = expr


class Holder:
    """An obligation or advice expression. ``on`` neither Permit nor Deny never fires."""

    def __init__(self, holder_id: str, on: Effect | None, assignments: list[AssignmentExpr]) -> None:
        self.id = holder_id
        self.on = on
        self.assignments = assignments


class Rule:
    def __init__(self, effect: Effect, target: list, condition: Expr | None, obligations: list[Holder], advice: list[Holder]) -> None:
        self.effect = effect
        self.target = target
        self.condition = condition
        self.obligations = obligations
        self.advice = advice


class Rules:
    def __init__(self, rules: list[Rule]) -> None:
        self.rules = rules


class Children:
    def __init__(self, children: list[int]) -> None:
        self.children = children


class Node:
    def __init__(self, node_id: str, target: list, alg: Alg, body: Rules | Children, obligations: list[Holder], advice: list[Holder]) -> None:
        self.id = node_id
        self.target = target
        self.alg = alg
        self.body = body
        self.index = None
        self.obligations = obligations
        self.advice = advice


class Tree:
    def __init__(self, nodes: list[Node], root: int, variables: list[Expr], designators: list[Designator], designator_types: list[Type]) -> None:
        self.nodes = nodes
        self.root = root
        self.variables = variables
        self.designators = designators
        self.designator_types = designator_types
