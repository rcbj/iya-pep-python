# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""XACML 3.0 Policy and PolicySet XML into the compiled tree."""

from __future__ import annotations

import xml.parsers.expat as expat

from iya_pep.engine.functions import Apply, BadLiteral, DesignatorExpr, FunctionRef, Literal, Variable, lookup, precompile
from iya_pep.engine.functions import Bag
from iya_pep.engine.index import TargetIndex
from iya_pep.engine.model import Alg, AlgKind, CompileException, Designator, Effect, PolicyDocument, type_from_uri
from iya_pep.engine.tree import AssignmentExpr, Children, Holder, Match, Node, Rule, Rules, Tree
from iya_pep.engine import values as V

MAX_DEPTH = 200
MAX_XML_DEPTH = 256


class _Fault(Exception):
    pass


class _Pending:
    def __init__(self, node: int, slot: int, target: str, row: int) -> None:
        self.node = node
        self.slot = slot
        self.target = target
        self.row = row


class _XNode:
    def __init__(self, name: str, attrs: dict[str, str]) -> None:
        self.name = name
        self.attrs = attrs
        self.parts: list = []


def _local_name(name: str) -> str:
    space = name.rfind(" ")
    return name if space < 0 else name[space + 1:]


def _parse_xml(xml: str) -> _XNode:
    parser = expat.ParserCreate(namespace_separator=" ")
    parser.buffer_text = True
    stack: list[_XNode] = []
    roots: list[_XNode] = []
    in_cdata = False

    def start(name: str, attrs: dict[str, str]) -> None:
        mapped = {_local_name(key): value for key, value in attrs.items()}
        node = _XNode(_local_name(name), mapped)
        if stack:
            stack[-1].parts.append(node)
        else:
            roots.append(node)
        stack.append(node)

    def end(_name: str) -> None:
        if stack:
            stack.pop()

    def char(data: str) -> None:
        if in_cdata or not stack:
            return
        stack[-1].parts.append(data)

    def cdata_start() -> None:
        nonlocal in_cdata
        in_cdata = True

    def cdata_end() -> None:
        nonlocal in_cdata
        in_cdata = False

    def doctype(*_args) -> None:
        raise _Fault("the document is not well-formed XML: a doctype is refused")

    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = char
    parser.StartCdataSectionHandler = cdata_start
    parser.EndCdataSectionHandler = cdata_end
    parser.StartDoctypeDeclHandler = doctype
    parser.ExternalEntityRefHandler = lambda *_args: 0
    try:
        parser.Parse(xml.encode("utf-8"), True)
    except _Fault:
        raise
    except expat.ExpatError as error:
        raise _Fault("the document is not well-formed XML: " + str(error)) from error
    except Exception as error:
        raise _Fault("the document is not well-formed XML: " + str(error)) from error
    if not roots:
        raise _Fault("the document is not well-formed XML: it has no root element")
    return roots[0]


def _elements(node: _XNode) -> list[_XNode]:
    return [part for part in node.parts if isinstance(part, _XNode)]


def _named(node: _XNode, name: str) -> list[_XNode]:
    return [child for child in _elements(node) if child.name == name]


def _first(node: _XNode, name: str) -> _XNode | None:
    for child in _elements(node):
        if child.name == name:
            return child
    return None


def _text_of(node: _XNode) -> str:
    out: list[str] = []

    def walk(current: _XNode) -> None:
        for part in current.parts:
            if isinstance(part, str):
                out.append(part)
            else:
                walk(part)

    walk(node)
    return "".join(out)


def _attribute(node: _XNode, name: str) -> str | None:
    if name not in node.attrs:
        return None
    value = node.attrs[name]
    return None if value == "" else value


def _required(node: _XNode, name: str) -> str:
    value = _attribute(node, name)
    if value is None:
        raise _Fault("<" + node.name + "> lacks its " + name + " attribute")
    return value


def _flag(node: _XNode, name: str) -> bool:
    value = node.attrs.get(name, "")
    return value == "true" or value == "1"


def _only_child(node: _XNode) -> _XNode:
    children = _elements(node)
    if len(children) != 1:
        raise _Fault("<" + node.name + "> must hold exactly one expression")
    return children[0]


def nests_deeper_than(xml: str, limit: int) -> bool:
    i = 0
    depth = 0
    length = len(xml)
    while i < length:
        at = xml.find("<", i)
        if at < 0:
            break
        i = at
        if xml.startswith("<!--", i):
            i = _skip_past(xml, i, "-->")
        elif xml.startswith("<![CDATA[", i):
            i = _skip_past(xml, i, "]]>")
        elif xml.startswith("<?", i):
            i = _skip_past(xml, i, "?>")
        elif xml.startswith("<!", i):
            i = _skip_past(xml, i, ">")
        elif xml.startswith("</", i):
            depth = max(0, depth - 1)
            i = _skip_past(xml, i, ">")
        else:
            quote = None
            j = i + 1
            while j < length:
                c = xml[j]
                if quote is None and (c == '"' or c == "'"):
                    quote = c
                elif quote is not None and c == quote:
                    quote = None
                elif quote is None and c == ">":
                    break
                j += 1
            prev_slash = j > 0 and j - 1 < length and xml[j - 1] == "/"
            if not prev_slash or j == i + 1:
                depth += 1
                if depth > limit:
                    return True
            i = min(j + 1, length)
    return False


def _skip_past(xml: str, start: int, end: str) -> int:
    at = xml.find(end, start)
    return len(xml) if at < 0 else at + len(end)


def _strip(text: str, prefix: str) -> str | None:
    return text[len(prefix):] if text.startswith(prefix) else None


def _legacy(policy_level: bool, effect: Effect) -> Alg:
    return Alg.legacy_policy(effect) if policy_level else Alg.legacy_rule(effect)


def _algorithm(uri: str, in_policy_set: bool) -> Alg | None:
    prefix = "urn:oasis:names:tc:xacml:"
    if not uri.startswith(prefix):
        return None
    rest = uri[len(prefix):]
    colon = rest.find(":")
    if colon < 0:
        return None
    version = rest[:colon]
    after = rest[colon + 1:]
    name = _strip(after, "policy-combining-algorithm:") if in_policy_set else _strip(after, "rule-combining-algorithm:")
    if name is None:
        name = _strip(after, "policy-combining-algorithm:")
    if name is None:
        name = _strip(after, "rule-combining-algorithm:")
    if name is None:
        return None
    policy_level = after.startswith("policy-")
    key = version + " " + name
    if key in ("3.0 deny-overrides", "3.0 ordered-deny-overrides"):
        return Alg.of(AlgKind.DENY_OVERRIDES)
    if key in ("3.0 permit-overrides", "3.0 ordered-permit-overrides"):
        return Alg.of(AlgKind.PERMIT_OVERRIDES)
    if key == "3.0 deny-unless-permit":
        return Alg.of(AlgKind.DENY_UNLESS_PERMIT)
    if key == "3.0 permit-unless-deny":
        return Alg.of(AlgKind.PERMIT_UNLESS_DENY)
    if key == "1.0 first-applicable":
        return Alg.of(AlgKind.FIRST_APPLICABLE)
    if key == "1.0 only-one-applicable":
        return Alg.of(AlgKind.ONLY_ONE_APPLICABLE) if policy_level and in_policy_set else None
    if key in ("1.0 deny-overrides", "1.1 ordered-deny-overrides"):
        return _legacy(policy_level, Effect.DENY)
    if key in ("1.0 permit-overrides", "1.1 ordered-permit-overrides"):
        return _legacy(policy_level, Effect.PERMIT)
    return None


def _references(expr, out: list[int]) -> None:
    if isinstance(expr, Variable):
        out.append(expr.index)
    elif isinstance(expr, Apply):
        for arg in expr.args:
            _references(arg, out)


def _check_acyclic(tree: Tree) -> int | None:
    marks = [0] * len(tree.nodes)
    for start in range(len(tree.nodes)):
        if marks[start] != 0:
            continue
        marks[start] = 1
        stack_node = [0] * (len(tree.nodes) * 2 + 2)
        stack_next = [0] * len(stack_node)
        top = 0
        stack_node[0] = start
        stack_next[0] = 0
        while top >= 0:
            node = stack_node[top]
            nxt = stack_next[top]
            top -= 1
            body = tree.nodes[node].body
            children = body.children if isinstance(body, Children) else []
            if nxt < len(children):
                top += 1
                stack_node[top] = node
                stack_next[top] = nxt + 1
                child = children[nxt]
                if marks[child] == 1:
                    return node
                if marks[child] == 0:
                    marks[child] = 1
                    top += 1
                    if top >= len(stack_node):
                        return node
                    stack_node[top] = child
                    stack_next[top] = 0
            else:
                marks[node] = 2
    return None


def _too_deep(tree: Tree) -> int | None:
    depth = [1] * len(tree.nodes)
    for _pass in range(MAX_DEPTH + 1):
        changed = False
        for i, node in enumerate(tree.nodes):
            if isinstance(node.body, Children):
                deepest = 0
                for child in node.body.children:
                    deepest = max(deepest, depth[child])
                deepest += 1
                if deepest > depth[i]:
                    depth[i] = deepest
                    changed = True
                if depth[i] > MAX_DEPTH:
                    return i
        if not changed:
            return None
    return None


def _build_indexes(tree: Tree) -> None:
    for node in tree.nodes:
        targets = []
        if isinstance(node.body, Rules):
            for rule in node.body.rules:
                targets.append(rule.target)
        elif isinstance(node.body, Children):
            for child in node.body.children:
                targets.append(tree.nodes[child].target)
        node.index = TargetIndex.build(targets)


class _Compiler:
    def __init__(self) -> None:
        self.nodes: list[Node] = []
        self.variables: list = []
        self.designators: list[Designator] = []
        self.designator_types: list = []
        self._interned: dict[Designator, int] = {}
        self.pending: list[_Pending] = []
        self.row = 0

    def document(self, xml: str) -> int:
        if nests_deeper_than(xml, MAX_XML_DEPTH):
            raise _Fault("the document's elements nest more than " + str(MAX_XML_DEPTH) + " deep")
        root = _parse_xml(xml)
        if root.name == "Policy":
            return self._policy(root, 1)
        if root.name == "PolicySet":
            return self._policy_set(root, 1)
        raise _Fault("a policy document's root must be <Policy> or <PolicySet>, not <" + root.name + ">")

    def _push(self, node: Node) -> int:
        self.nodes.append(node)
        return len(self.nodes) - 1

    def _policy_set(self, node: _XNode, depth: int) -> int:
        if depth > MAX_DEPTH:
            raise _Fault("policies nest more than " + str(MAX_DEPTH) + " deep")
        ident = _required(node, "PolicySetId")
        alg_id = _required(node, "PolicyCombiningAlgId")
        alg = _algorithm(alg_id, True)
        if alg is None:
            raise _Fault('unknown policy-combining algorithm "' + alg_id + '"')
        target = self._target(_first(node, "Target"))
        children: list[int] = []
        references: list[_Pending] = []
        for child in _elements(node):
            name = child.name
            if name == "Policy":
                children.append(self._policy(child, depth + 1))
            elif name == "PolicySet":
                children.append(self._policy_set(child, depth + 1))
            elif name in ("PolicyIdReference", "PolicySetIdReference"):
                references.append(_Pending(0, len(children), V.trim_unicode(_text_of(child)), self.row))
                children.append(-1)
        obligations = self._holders(node, "ObligationExpressions", "ObligationExpression", "ObligationId", "FulfillOn", None)
        advice = self._holders(node, "AdviceExpressions", "AdviceExpression", "AdviceId", "AppliesTo", None)
        index = self._push(Node(ident, target, alg, Children(children), obligations, advice))
        for reference in references:
            self.pending.append(_Pending(index, reference.slot, reference.target, reference.row))
        return index

    def _policy(self, node: _XNode, depth: int) -> int:
        if depth > MAX_DEPTH:
            raise _Fault("policies nest more than " + str(MAX_DEPTH) + " deep")
        ident = _required(node, "PolicyId")
        alg_id = _required(node, "RuleCombiningAlgId")
        alg = _algorithm(alg_id, False)
        if alg is None:
            raise _Fault('unknown rule-combining algorithm "' + alg_id + '"')
        scope: dict[str, int] = {}
        definitions = _named(node, "VariableDefinition")
        base = len(self.variables)
        for i, definition in enumerate(definitions):
            variable = _required(definition, "VariableId")
            if variable in scope:
                raise _Fault('VariableId "' + variable + '" is defined twice')
            scope[variable] = base + i
            self.variables.append(BadLiteral.INSTANCE)
        for i, definition in enumerate(definitions):
            self.variables[base + i] = self._expression(_only_child(definition), scope, 0)
        self._check_variables(base, len(definitions))
        target = self._target(_first(node, "Target"))
        rules = []
        rule_ids: set[str] = set()
        for rule in _named(node, "Rule"):
            rule_id = _required(rule, "RuleId")
            if rule_id in rule_ids:
                raise _Fault('RuleId "' + rule_id + '" appears twice')
            rule_ids.add(rule_id)
            rules.append(self._rule(rule, scope))
        obligations = self._holders(node, "ObligationExpressions", "ObligationExpression", "ObligationId", "FulfillOn", scope)
        advice = self._holders(node, "AdviceExpressions", "AdviceExpression", "AdviceId", "AppliesTo", scope)
        return self._push(Node(ident, target, alg, Rules(rules), obligations, advice))

    def _check_variables(self, base: int, count: int) -> None:
        depends: list[list[int]] = []
        for i in range(count):
            found: list[int] = []
            _references(self.variables[base + i], found)
            local = []
            for variable in found:
                relative = variable - base
                if 0 <= relative < count:
                    local.append(relative)
            depends.append(local)
        marks = [0] * count
        for start in range(count):
            if marks[start] != 0:
                continue
            marks[start] = 1
            stack_var = [0] * (count * 2 + 2)
            stack_next = [0] * len(stack_var)
            top = 0
            stack_var[0] = start
            stack_next[0] = 0
            while top >= 0:
                variable = stack_var[top]
                nxt = stack_next[top]
                top -= 1
                edges = depends[variable]
                if nxt < len(edges):
                    top += 1
                    stack_var[top] = variable
                    stack_next[top] = nxt + 1
                    other = edges[nxt]
                    if marks[other] == 1:
                        raise _Fault("a VariableDefinition refers to itself, directly or through another")
                    if marks[other] == 0:
                        marks[other] = 1
                        top += 1
                        stack_var[top] = other
                        stack_next[top] = 0
                else:
                    marks[variable] = 2

    def _rule(self, node: _XNode, scope: dict[str, int]) -> Rule:
        effect_text = _required(node, "Effect")
        effect = Effect.parse(effect_text)
        if effect is None:
            raise _Fault('a Rule\'s Effect cannot be "' + effect_text + '"')
        condition = _first(node, "Condition")
        condition_expr = None if condition is None else self._expression(_only_child(condition), scope, 0)
        return Rule(
            effect,
            self._target(_first(node, "Target")),
            condition_expr,
            self._holders(node, "ObligationExpressions", "ObligationExpression", "ObligationId", "FulfillOn", scope),
            self._holders(node, "AdviceExpressions", "AdviceExpression", "AdviceId", "AppliesTo", scope),
        )

    def _holders(self, parent: _XNode, wrapper: str, item: str, id_attribute: str, on_attribute: str, scope: dict[str, int] | None) -> list[Holder]:
        container = _first(parent, wrapper)
        if container is None:
            return []
        holders = []
        for node in _named(container, item):
            assignments = []
            for assignment in _named(node, "AttributeAssignmentExpression"):
                assignments.append(AssignmentExpr(
                    _required(assignment, "AttributeId"),
                    _attribute(assignment, "Category"),
                    _attribute(assignment, "Issuer"),
                    self._expression(_only_child(assignment), scope, 0),
                ))
            holders.append(Holder(_required(node, id_attribute), Effect.parse(_required(node, on_attribute)), assignments))
        return holders

    def _target(self, node: _XNode | None) -> list:
        if node is None:
            return []
        target = []
        for any_of in _named(node, "AnyOf"):
            alls = []
            for all_of in _named(any_of, "AllOf"):
                matches = [self._match(match) for match in _named(all_of, "Match")]
                if not matches:
                    raise _Fault("<AllOf> must hold at least one <Match>")
                alls.append(matches)
            if not alls:
                raise _Fault("<AnyOf> must hold at least one <AllOf>")
            target.append(alls)
        return target

    def _match(self, node: _XNode) -> Match:
        match_id = _required(node, "MatchId")
        func = lookup(match_id)
        if func is None:
            raise _Fault('unknown function "' + match_id + '"')
        literal = _first(node, "AttributeValue")
        if literal is None:
            raise _Fault("<Match> must hold an <AttributeValue>")
        attribute = _first(node, "AttributeDesignator")
        if attribute is None:
            attribute = _first(node, "AttributeSelector")
        if attribute is None:
            raise _Fault("<Match> must hold an <AttributeDesignator> or an <AttributeSelector>")
        literal_expr = self._expression(literal, None, 0)
        return Match(precompile(func, literal_expr), literal_expr, self._expression(attribute, None, 0))

    def _intern(self, designator: Designator) -> int:
        existing = self._interned.get(designator)
        if existing is not None:
            return existing
        ident = len(self.designators)
        self.designator_types.append(type_from_uri(designator.data_type))
        self.designators.append(designator)
        self._interned[designator] = ident
        return ident

    def _expression(self, node: _XNode, scope: dict[str, int] | None, depth: int):
        if depth > MAX_DEPTH:
            raise _Fault("an expression nests more than " + str(MAX_DEPTH) + " deep")
        name = node.name
        if name == "AttributeValue":
            kind = type_from_uri(_required(node, "DataType"))
            parsed = V.parse(kind, _text_of(node))
            if parsed is None:
                return BadLiteral.INSTANCE
            return Literal(Bag.one(kind, parsed))
        if name == "AttributeDesignator":
            designator = Designator(
                _required(node, "Category"),
                _required(node, "AttributeId"),
                V.canonical_uri(_required(node, "DataType")),
                _attribute(node, "Issuer"),
            )
            return DesignatorExpr(self._intern(designator), _flag(node, "MustBePresent"))
        if name == "AttributeSelector":
            _required(node, "Category")
            _required(node, "Path")
            _required(node, "DataType")
            from iya_pep.engine.functions import Selector
            return Selector.INSTANCE
        if name == "Apply":
            function_id = _required(node, "FunctionId")
            func = lookup(function_id)
            if func is None:
                raise _Fault('unknown function "' + function_id + '"')
            args = []
            for child in _elements(node):
                if child.name != "Description":
                    args.append(self._expression(child, scope, depth + 1))
            first = args[0] if args else None
            return Apply(precompile(func, first), args)
        if name == "Function":
            function_id = _required(node, "FunctionId")
            func = lookup(function_id)
            if func is None:
                raise _Fault('unknown function "' + function_id + '"')
            return FunctionRef(func)
        if name == "VariableReference":
            variable = _required(node, "VariableId")
            index = None if scope is None else scope.get(variable)
            if index is None:
                raise _Fault(
                    'VariableReference names "' + variable + '", which no VariableDefinition of the Policy defines'
                )
            return Variable(index)
        raise _Fault("<" + name + "> is not a XACML expression")


def compile_documents(rows: list[PolicyDocument]) -> Tree:
    roots = [row for row in rows if row.is_root]
    if len(roots) != 1:
        ids = ", ".join(row.policy_id for row in roots)
        raise CompileException(ids, "a set needs exactly one root row, and this one has " + str(len(roots)))
    compiler = _Compiler()
    by_id: dict[str, int] = {}
    root = 0
    for i, row in enumerate(rows):
        compiler.row = i
        try:
            node = compiler.document(row.document)
        except _Fault as fault:
            raise CompileException(row.policy_id, str(fault)) from None
        if row.policy_id in by_id:
            raise CompileException(row.policy_id, "two rows of the set carry this policy id")
        by_id[row.policy_id] = node
        if row.is_root:
            root = node
    for reference in compiler.pending:
        row = rows[reference.row]
        target = by_id.get(reference.target)
        if target is None:
            raise CompileException(row.policy_id, 'the reference to "' + reference.target + '" names no row of the set')
        body = compiler.nodes[reference.node].body
        if isinstance(body, Children):
            body.children[reference.slot] = target
    tree = Tree(compiler.nodes, root, compiler.variables, compiler.designators, compiler.designator_types)
    cycle = _check_acyclic(tree)
    if cycle is not None:
        raise CompileException(tree.nodes[cycle].id, "the policy references itself, directly or through others")
    deep = _too_deep(tree)
    if deep is not None:
        ident = tree.nodes[deep].id
        for key, value in by_id.items():
            if value == deep:
                ident = key
                break
        raise CompileException(ident, "policies nest more than " + str(MAX_DEPTH) + " deep")
    _build_indexes(tree)
    return tree
