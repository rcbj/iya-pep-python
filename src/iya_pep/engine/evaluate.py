# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""Evaluation of one request against the compiled tree."""

from __future__ import annotations

from enum import Enum

from iya_pep.engine.functions import Apply, BadLiteral, Bag, DesignatorExpr, FunctionRef, Literal, Selector, Variable, call, call_lazy
from iya_pep.engine.model import (
    AlgKind,
    Assignment,
    AttributeValue,
    Effect,
    EngineDecision,
    EngineResponse,
    Indet,
    Names,
    Obligation,
    Request,
    Resolver,
    Type,
)
from iya_pep.engine.tree import Children, Holder, Node, Rules, Tree
from iya_pep.engine import values as V

_CURRENT_TIME = "urn:oasis:names:tc:xacml:1.0:environment:current-time"
_CURRENT_DATE = "urn:oasis:names:tc:xacml:1.0:environment:current-date"
_CURRENT_DATE_TIME = "urn:oasis:names:tc:xacml:1.0:environment:current-dateTime"


class _Ext(Enum):
    PERMIT = "Permit"
    DENY = "Deny"
    NOT_APPLICABLE = "NotApplicable"
    IND_D = "Indeterminate{D}"
    IND_P = "Indeterminate{P}"
    IND_DP = "Indeterminate{DP}"

    def indeterminate(self) -> bool:
        return self in (_Ext.IND_D, _Ext.IND_P, _Ext.IND_DP)

    @staticmethod
    def of(effect: Effect) -> "_Ext":
        return _Ext.PERMIT if effect is Effect.PERMIT else _Ext.DENY

    @staticmethod
    def failed(effect: Effect) -> "_Ext":
        return _Ext.IND_P if effect is Effect.PERMIT else _Ext.IND_D


class _MatchResult(Enum):
    MATCH = "match"
    NO_MATCH = "no"
    INDETERMINATE = "indeterminate"


class _Outcome:
    def __init__(self, decision: _Ext, status, obligations: list, advice: list) -> None:
        self.decision = decision
        self.status = status
        self.obligations = obligations
        self.advice = advice

    @staticmethod
    def of(decision: _Ext) -> "_Outcome":
        return _Outcome(decision, None, [], [])

    @staticmethod
    def failed(decision: _Ext, error: Indet) -> "_Outcome":
        return _Outcome(decision, error.status, [], [])


class _TargetResult:
    def __init__(self, result: _MatchResult, error: Indet | None) -> None:
        self.result = result
        self.error = error


class _Slot:
    def __init__(self) -> None:
        self.bag = None
        self.error: Indet | None = None


class _Gathered:
    def __init__(self) -> None:
        self.status = None
        self.permit_obligations: list = []
        self.permit_advice: list = []
        self.deny_obligations: list = []
        self.deny_advice: list = []

    def add(self, outcome: _Outcome) -> _Ext:
        if self.status is None:
            self.status = outcome.status
        if outcome.decision is _Ext.PERMIT:
            self.permit_obligations.extend(outcome.obligations)
            self.permit_advice.extend(outcome.advice)
        elif outcome.decision is _Ext.DENY:
            self.deny_obligations.extend(outcome.obligations)
            self.deny_advice.extend(outcome.advice)
        return outcome.decision

    def finish(self, decision: _Ext) -> _Outcome:
        if decision is _Ext.PERMIT:
            obligations = self.permit_obligations
            advice = self.permit_advice
        elif decision is _Ext.DENY:
            obligations = self.deny_obligations
            advice = self.deny_advice
        else:
            obligations = []
            advice = []
        return _Outcome(decision, self.status, obligations, advice)


class _Eval:
    def __init__(self, tree: Tree, request: Request, now: int, resolver: Resolver) -> None:
        self.tree = tree
        self.request = request
        self.resolver = resolver
        self.now = now
        self.bags: list[_Slot | None] = [None] * len(tree.designators)
        self.variables: list[_Slot | None] = [None] * len(tree.variables)

    def designator(self, ident: int) -> Bag:
        slot = self.bags[ident] if 0 <= ident < len(self.bags) else None
        if slot is not None:
            if slot.error is not None:
                raise slot.error
            return slot.bag
        bag = None
        error = None
        try:
            bag = self._resolve(ident)
        except Indet as caught:
            error = caught
        if 0 <= ident < len(self.bags):
            filled = _Slot()
            filled.bag = bag
            filled.error = error
            self.bags[ident] = filled
        if error is not None:
            raise error
        return bag

    def _resolve(self, ident: int) -> Bag:
        designator = self.tree.designators[ident]
        kind = self.tree.designator_types[ident]
        values: list = []
        for category in self.request.categories or []:
            if category is None or designator.category != category.category or category.attributes is None:
                continue
            for attribute in category.attributes:
                if attribute is None or designator.attribute_id != attribute.attribute_id:
                    continue
                if designator.issuer is not None and designator.issuer != attribute.issuer:
                    continue
                if attribute.values is None:
                    continue
                for value in attribute.values:
                    _take(kind, designator.data_type, value, values)
        if not values:
            resolved = self.resolver.resolve(designator)
            if resolved is not None:
                for value in resolved:
                    _take(kind, designator.data_type, value, values)
        if not values and Names.ENVIRONMENT == designator.category:
            shape = None
            if designator.attribute_id == _CURRENT_DATE_TIME and kind is Type.DATE_TIME:
                shape = V.Shape.DATE_TIME
            elif designator.attribute_id == _CURRENT_DATE and kind is Type.DATE:
                shape = V.Shape.DATE
            elif designator.attribute_id == _CURRENT_TIME and kind is Type.TIME:
                shape = V.Shape.TIME
            if shape is not None:
                values.append(V.TemporalVal(V.now_temporal(self.now, shape)))
        return Bag.from_list(kind, values)

    def variable(self, index: int) -> Bag:
        if index < 0 or index >= len(self.variables):
            raise Indet.syntax("an unknown variable")
        slot = self.variables[index]
        if slot is not None:
            if slot.error is not None:
                raise slot.error
            return slot.bag
        bag = None
        error = None
        try:
            expr = self.tree.variables[index]
            bag = None if expr is None else self.expr(expr)
            if bag is None:
                raise Indet.syntax("an unknown variable")
        except Indet as caught:
            error = caught
        filled = _Slot()
        filled.bag = bag
        filled.error = error
        self.variables[index] = filled
        if error is not None:
            raise error
        return bag

    def expr(self, expr) -> Bag:
        if isinstance(expr, Literal):
            return expr.bag
        if isinstance(expr, BadLiteral):
            raise Indet.syntax("a literal is not a valid lexical form of its type")
        if isinstance(expr, DesignatorExpr):
            bag = self.designator(expr.id)
            if expr.must_be_present and len(bag) == 0:
                raise Indet.missing("a MustBePresent attribute is absent")
            return bag
        if isinstance(expr, Selector):
            raise Indet.processing("AttributeSelector needs XPath, which this engine does not evaluate")
        if isinstance(expr, Variable):
            return self.variable(expr.index)
        if isinstance(expr, FunctionRef):
            raise Indet.syntax("a <Function> is only an argument of a higher-order function")
        if isinstance(expr, Apply):
            if expr.func.is_lazy():
                return call_lazy(expr.func, expr.args, self.expr)
            args = [self.expr(arg) for arg in expr.args]
            return call(expr.func, args)
        raise Indet.processing("an expression could not be evaluated")

    def _matches(self, match) -> bool:
        bag = self.expr(match.attribute)
        literal = self.expr(match.literal)
        first = None
        for value in bag.values:
            try:
                result = call(match.func, [literal, Bag.one(bag.ty, value)])
                if len(result.values) == 1 and isinstance(result.values[0], V.BoolVal) and result.values[0].value:
                    return True
            except Indet as error:
                if first is None:
                    first = error
        if first is not None:
            raise first
        return False

    def target(self, target: list) -> _TargetResult:
        error = None
        for any_of in target:
            any_error = None
            indeterminate = False
            matched = False
            for all_of in any_of:
                all_error = None
                no_match = False
                for match in all_of:
                    try:
                        if not self._matches(match):
                            no_match = True
                            break
                    except Indet as caught:
                        if all_error is None:
                            all_error = caught
                if no_match:
                    continue
                if all_error is None:
                    matched = True
                    break
                indeterminate = True
                if any_error is None:
                    any_error = all_error
            if matched:
                continue
            if not indeterminate:
                return _TargetResult(_MatchResult.NO_MATCH, None)
            if error is None:
                error = any_error if any_error is not None else Indet.processing("a Target could not be evaluated")
        if error is not None:
            return _TargetResult(_MatchResult.INDETERMINATE, error)
        return _TargetResult(_MatchResult.MATCH, None)

    def rule(self, rule) -> _Outcome:
        failed = _Ext.failed(rule.effect)
        matched = self.target(rule.target)
        if matched.result is _MatchResult.NO_MATCH:
            return _Outcome.of(_Ext.NOT_APPLICABLE)
        if matched.result is _MatchResult.INDETERMINATE:
            error = matched.error if matched.error is not None else Indet.processing("a Target could not be evaluated")
            return _Outcome.failed(failed, error)
        if rule.condition is not None:
            try:
                bag = self.expr(rule.condition)
            except Indet as error:
                return _Outcome.failed(failed, error)
            try:
                holds = bag.as_boolean()
            except Indet:
                return _Outcome.failed(failed, Indet.processing("a Condition must evaluate to exactly one boolean"))
            if not holds:
                return _Outcome.of(_Ext.NOT_APPLICABLE)
        decision = _Ext.of(rule.effect)
        try:
            obligations = self._collect(rule.obligations, decision)
            advice = self._collect(rule.advice, decision)
            return _Outcome(decision, None, obligations, advice)
        except Indet as error:
            return _Outcome.failed(failed, error)

    def node(self, index: int) -> _Outcome:
        current = self.tree.nodes[index]
        matched = self.target(current.target)
        if matched.result is _MatchResult.NO_MATCH:
            return _Outcome.of(_Ext.NOT_APPLICABLE)
        if matched.result is _MatchResult.INDETERMINATE:
            error = matched.error if matched.error is not None else Indet.processing("a Target could not be evaluated")
            return _Outcome.failed(_Ext.IND_DP, error)
        candidates = None if current.index is None else current.index.candidates(self.designator)
        if isinstance(current.body, Rules):
            rules = current.body.rules
            return self._attach(current, self._combine(current, len(rules), lambda i: _Outcome.of(_Ext.NOT_APPLICABLE) if _skip(candidates, i) else self.rule(rules[i])))
        children = current.body.children
        if current.alg.kind is AlgKind.ONLY_ONE_APPLICABLE:
            picked, refusal = self._only_one(children, candidates)
            if refusal:
                return picked
            return self._attach(current, picked)
        return self._attach(current, self._combine(current, len(children), lambda i: _Outcome.of(_Ext.NOT_APPLICABLE) if _skip(candidates, i) else self.node(children[i])))

    def _only_one(self, children: list[int], candidates) -> tuple[_Outcome, bool]:
        selected = None
        for i, child in enumerate(children):
            if _skip(candidates, i):
                continue
            matched = self.target(self.tree.nodes[child].target)
            if matched.result is _MatchResult.INDETERMINATE:
                error = matched.error if matched.error is not None else Indet.processing("a Target could not be evaluated")
                return _Outcome.failed(_Ext.IND_DP, error), True
            if matched.result is _MatchResult.MATCH:
                if selected is not None:
                    return _Outcome.failed(_Ext.IND_DP, Indet.processing("more than one policy of an only-one-applicable set applies")), True
                selected = child
        if selected is None:
            return _Outcome.of(_Ext.NOT_APPLICABLE), False
        return self.node(selected), False

    def _attach(self, node: Node, outcome: _Outcome) -> _Outcome:
        if outcome.decision in (_Ext.PERMIT, _Ext.DENY):
            outcome.obligations.extend(self._collect(node.obligations, outcome.decision))
            outcome.advice.extend(self._collect(node.advice, outcome.decision))
        return outcome

    def _collect(self, holders: list[Holder], decision: _Ext) -> list:
        resolved = []
        for holder in holders:
            if holder.on is None or _Ext.of(holder.on) is not decision:
                continue
            assignments: list[Assignment] = []
            for assignment in holder.assignments:
                self._assign(assignment, assignments)
            resolved.append(Obligation(holder.id, assignments))
        return resolved

    def _assign(self, assignment, out: list[Assignment]) -> None:
        bag = self.expr(assignment.expr)
        data_type = bag.ty.uri()
        if data_type is None:
            raise Indet.syntax("an assignment's datatype is unknown")
        for value in bag.values:
            written = V.write(bag.ty, value)
            if written is None:
                raise Indet.syntax("an assignment's value cannot be written")
            out.append(Assignment(assignment.attribute_id, assignment.category, assignment.issuer, data_type, written))

    def _combine(self, node: Node, count: int, child) -> _Outcome:
        gathered = _Gathered()
        kind = node.alg.kind
        if kind in (AlgKind.DENY_OVERRIDES, AlgKind.PERMIT_OVERRIDES):
            deny_wins = kind is AlgKind.DENY_OVERRIDES
            wins = _Ext.DENY if deny_wins else _Ext.PERMIT
            loses = _Ext.PERMIT if deny_wins else _Ext.DENY
            seen_d = False
            seen_p = False
            seen_dp = False
            saw_loser = False
            for i in range(count):
                found = gathered.add(child(i))
                if found is wins:
                    return gathered.finish(wins)
                if found is loses:
                    saw_loser = True
                if found is _Ext.IND_D:
                    seen_d = True
                elif found is _Ext.IND_P:
                    seen_p = True
                elif found is _Ext.IND_DP:
                    seen_dp = True
            win_ind = seen_d if deny_wins else seen_p
            lose_ind = seen_p if deny_wins else seen_d
            win_ext = _Ext.IND_D if deny_wins else _Ext.IND_P
            lose_ext = _Ext.IND_P if deny_wins else _Ext.IND_D
            if seen_dp or (win_ind and (lose_ind or saw_loser)):
                decision = _Ext.IND_DP
            elif win_ind:
                decision = win_ext
            elif saw_loser:
                decision = loses
            elif lose_ind:
                decision = lose_ext
            else:
                decision = _Ext.NOT_APPLICABLE
        elif kind in (AlgKind.DENY_UNLESS_PERMIT, AlgKind.PERMIT_UNLESS_DENY):
            permit_wins = kind is AlgKind.DENY_UNLESS_PERMIT
            wins = _Ext.PERMIT if permit_wins else _Ext.DENY
            for i in range(count):
                if gathered.add(child(i)) is wins:
                    return gathered.finish(wins)
            decision = _Ext.DENY if permit_wins else _Ext.PERMIT
        elif kind is AlgKind.FIRST_APPLICABLE:
            for i in range(count):
                found = gathered.add(child(i))
                if found is _Ext.NOT_APPLICABLE:
                    continue
                if found.indeterminate():
                    return gathered.finish(_Ext.IND_DP)
                return gathered.finish(found)
            decision = _Ext.NOT_APPLICABLE
        elif kind in (AlgKind.LEGACY_RULE_OVERRIDES, AlgKind.LEGACY_POLICY_OVERRIDES):
            effect = node.alg.effect
            overriding = _Ext.of(effect)
            other = _Ext.PERMIT if effect is Effect.DENY else _Ext.DENY
            could_override = _Ext.IND_D if effect is Effect.DENY else _Ext.IND_P
            error = False
            potential = False
            saw_other = False
            for i in range(count):
                found = gathered.add(child(i))
                if found is overriding:
                    return gathered.finish(overriding)
                if found is other:
                    saw_other = True
                elif found.indeterminate():
                    error = True
                    if found is could_override or found is _Ext.IND_DP:
                        potential = True
            if kind is AlgKind.LEGACY_RULE_OVERRIDES:
                if potential:
                    decision = _Ext.IND_DP
                elif saw_other:
                    decision = other
                elif error:
                    decision = _Ext.IND_DP
                else:
                    decision = _Ext.NOT_APPLICABLE
            elif error:
                decision = overriding
            elif saw_other:
                decision = other
            else:
                decision = _Ext.NOT_APPLICABLE
        else:
            raise Indet.syntax("only-one-applicable combines policies, not rules")
        return gathered.finish(decision)


def _take(kind: Type, data_type: str, value: AttributeValue | None, values: list) -> None:
    if value is None or V.canonical_uri(value.data_type) != data_type:
        return
    parsed = V.parse(kind, value.value)
    if parsed is None:
        raise Indet.syntax("a request value is not a valid lexical form of its type")
    values.append(parsed)


def _skip(candidates, index: int) -> bool:
    return candidates is not None and (index >= len(candidates) or not candidates[index])


def evaluate(tree: Tree, request: Request, now: int, resolver: Resolver) -> EngineResponse:
    runner = _Eval(tree, request, now, resolver)
    try:
        outcome = runner.node(tree.root)
    except Indet as error:
        outcome = _Outcome.failed(_Ext.IND_DP, error)
    if outcome.decision is _Ext.PERMIT:
        decision = EngineDecision.PERMIT
    elif outcome.decision is _Ext.DENY:
        decision = EngineDecision.DENY
    elif outcome.decision is _Ext.NOT_APPLICABLE:
        decision = EngineDecision.NOT_APPLICABLE
    else:
        decision = EngineDecision.INDETERMINATE
    status = outcome.status.uri() if decision is EngineDecision.INDETERMINATE and outcome.status is not None else Names.STATUS_OK
    return EngineResponse(decision, outcome.obligations, outcome.advice, status)
