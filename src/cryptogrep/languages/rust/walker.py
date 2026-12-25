"""Track Rust bindings and turn calls and references into catalog usage sites."""

from __future__ import annotations

from collections.abc import Generator, Iterator

from tree_sitter import Node

from ...catalog import Catalog
from ...model import (
    Argument,
    Location,
    SiteValue,
    SourceFile,
    Symbol,
    Syntax,
    UsageSite,
)
from ...scopes import UNKNOWN, Scope, Value, join_bindings, names_between
from ...treesitter import node_text, unparenthesized
from .names import Names, Resolver, path_of

# A child returns None when control cannot reach the next statement.
Step = Generator["Step", Value | None, Value | None]
COMMENTS = {"line_comment", "block_comment"}


def join_arms(scope: Scope, arms: list[tuple[Scope, Value]]) -> Value | None:
    """Merge the bindings and result of every arm that can reach the next statement."""
    if not arms:
        return None
    scope.join([branch for branch, _ in arms])
    result = arms[0][1]
    for _, value in arms[1:]:
        merged = join_bindings(result, value)
        result = merged if isinstance(merged, Value) else UNKNOWN
    return result


def patterns(node: Node | None) -> Iterator[Node]:
    """Bindings in a pattern, excluding constructor names and types."""
    pending = [node] if node else []
    while pending:
        item = pending.pop()
        if item.type in {"identifier", "shorthand_field_identifier"}:
            yield item
        elif item.type not in {"scoped_identifier", "type_identifier"}:
            pending.extend(
                child
                for child in item.named_children
                if child
                not in (
                    item.child_by_field_name("type"),
                    item.child_by_field_name("condition"),
                )
            )


class Walker:
    def __init__(self, file: SourceFile, catalog: Catalog, resolver: Resolver) -> None:
        self.file = file
        self.catalog = catalog
        self.resolver = resolver
        self.data = resolver.root.data
        self.sites: list[UsageSite] = []

    def walk(self, root: Node) -> list[UsageSite]:
        """Use a stack so deeply nested expressions don't consume Python frames."""
        stack = [self.visit(root, self.resolver.root, Scope())]
        value = None
        while stack:
            try:
                stack.append(stack[-1].send(value))
                value = None
            except StopIteration as done:
                stack.pop()
                value = done.value
        return self.sites

    def name(self, node: Node) -> str:
        return node_text(self.data, node).removeprefix("r#")

    def bind(self, scope: Scope, pattern: Node | None, value: Value = UNKNOWN) -> None:
        for name in patterns(pattern):
            scope.bind(self.name(name), value if name == pattern else UNKNOWN)

    def annotated(self, node: Node, names: Names, value: Value = UNKNOWN) -> Value:
        """Keep the initializer's evidence when a binding gives its receiver type."""
        annotation = node.child_by_field_name("type")
        while annotation and annotation.type == "reference_type":
            annotation = annotation.child_by_field_name("type")
        if path := path_of(self.data, annotation):
            symbol = self.resolver.resolve(names, path, self.catalog)
            if symbol and self.catalog.is_type(symbol):
                return Value(symbol, value.known)
        return value

    def target(self, node: Node, names: Names, scope: Scope) -> Symbol | None:
        path = path_of(self.data, node)
        if not path or (len(path) == 1 and isinstance(scope.lookup(path[0]), Value)):
            return None
        return self.resolver.resolve(names, path, self.catalog)

    def record(
        self,
        node: Node,
        symbol: Symbol,
        syntax: Syntax,
        args: tuple[Argument | None, ...] = (),
        receiver: SiteValue | None = None,
    ) -> Value:
        self.sites.append(
            UsageSite(
                symbol,
                node_text(self.data, node),
                Location.from_node(self.file, self.data, node),
                arguments=args,
                receiver=receiver,
                syntax=syntax,
            )
        )
        returns = self.catalog.returns(symbol) if syntax == Syntax.CALL else ()
        return Value(returns[0] if returns else None, SiteValue(len(self.sites) - 1))

    def call(self, node: Node, names: Names, scope: Scope) -> Step:
        function = node.child_by_field_name("function")
        arguments = node.child_by_field_name("arguments")
        if not function or not arguments:
            return UNKNOWN
        function = unparenthesized(function)
        receiver = None
        symbol = None
        method = function
        if function.type == "generic_function":
            method = function.child_by_field_name("function") or function
        if method.type == "field_expression":
            owner = method.child_by_field_name("value")
            field = method.child_by_field_name("field")
            if owner and field:
                value = yield self.visit(owner, names, scope)
                if value and isinstance(value.type, Symbol):
                    member = Symbol(
                        value.type.name + "::" + self.name(field), value.type.modules
                    )
                    if self.catalog.declares(member):
                        symbol = member
                        if isinstance(value.known, SiteValue):
                            receiver = value.known
        elif method.type in {"identifier", "scoped_identifier"}:
            symbol = self.target(method, names, scope)
        else:
            yield self.visit(method, names, scope)

        args: list[Argument | None] = []
        for arg in arguments.named_children:
            if arg.type not in COMMENTS:
                value = yield self.visit(arg, names, scope)
                args.append(value.known if value else None)
        while args and args[-1] is None:
            args.pop()
        if symbol:
            return self.record(function, symbol, Syntax.CALL, tuple(args), receiver)
        return UNKNOWN

    def condition(self, node: Node, names: Names, scope: Scope) -> Step:
        """let chains bind names for the remaining tests and the true branch."""
        for test in node.named_children if node.type == "let_chain" else [node]:
            yield self.visit(test, names, scope)
            if test.type == "let_condition":
                self.bind(scope, test.child_by_field_name("pattern"))
        return UNKNOWN

    def visit(self, node: Node, names: Names, scope: Scope) -> Step:
        kind = node.type
        if (
            kind
            in {
                "use_declaration",
                "extern_crate_declaration",
                "macro_invocation",
                "macro_definition",
                "attribute_item",
                "inner_attribute_item",
                "type_item",
                "struct_item",
                "enum_item",
                "union_item",
                "token_tree",
                "type_arguments",
                "type_parameters",
                "scoped_type_identifier",
                "function_signature_item",
            }
            or kind in COMMENTS
        ):
            return UNKNOWN
        if kind == "mod_item":
            body = node.child_by_field_name("body")
            name = node.child_by_field_name("name")
            if body and name and self.name(name) in names.modules:
                child = self.resolver.child(names, self.name(name))
                yield self.visit(body, child, Scope())
            return UNKNOWN
        if kind in {"impl_item", "trait_item", "function_item"}:
            if types := node.child_by_field_name("type_parameters"):
                names = Names(names.directory, self.data, enclosing=names)
                for parameter in types.named_children:
                    if name := parameter.child_by_field_name("name"):
                        names.aliases[self.name(name)] = []
        if kind in {"function_item", "closure_expression", "async_block"}:
            local = Scope()
            if kind != "function_item":
                # A deferred body may execute later or not at all. A move
                # capture operates on its own copy of a binding.
                writes = names_between(
                    self.resolver.writes, node.start_byte, node.end_byte
                )
                if not any(c.type == "move" for c in node.children):
                    scope.invalidate(writes)
                local = scope.fork().block()
                if kind == "closure_expression":
                    local.invalidate(writes)
            if kind == "async_block":
                for child in node.named_children:
                    yield self.visit(child, names, local)
                return UNKNOWN
            params = node.child_by_field_name("parameters")
            if params:
                for p in params.named_children:
                    pattern = p.child_by_field_name("pattern") or p
                    self.bind(local, pattern, self.annotated(p, names))
            if body := node.child_by_field_name("body"):
                yield self.visit(body, names, local)
            return UNKNOWN
        if kind == "block":
            scope = scope.block()
            names = self.resolver.block(names, node, self.data)
            # An explicit value import takes precedence over an outer local
            # throughout this block, until a let binding shadows it.
            for name in names.aliases:
                if isinstance(scope.lookup(name), Value):
                    symbol = self.resolver.resolve(names, (name,), self.catalog)
                    if symbol and not self.catalog.is_type(symbol):
                        scope.bind(name, symbol)
            result = UNKNOWN
            terminated = False
            for child in node.named_children:
                if child.type not in COMMENTS:
                    result = yield self.visit(child, names, scope)
                    if result is None and not terminated:
                        # Still inventory unreachable calls without allowing
                        # their assignments to affect a reachable path.
                        terminated = True
                        scope = scope.fork()
            return None if terminated else result
        if kind in {"return_expression", "break_expression", "continue_expression"}:
            for child in node.named_children:
                yield self.visit(child, names, scope)
            return None
        if kind in {"let_declaration", "assignment_expression"}:
            source = node.child_by_field_name("value") or node.child_by_field_name(
                "right"
            )
            value = (yield self.visit(source, names, scope)) if source else UNKNOWN
            if value is None:
                return None
            if kind == "let_declaration":
                if alternative := node.child_by_field_name("alternative"):
                    yield self.visit(alternative, names, scope.fork())
                self.bind(
                    scope,
                    node.child_by_field_name("pattern"),
                    self.annotated(node, names, value),
                )
            elif left := node.child_by_field_name("left"):
                left = unparenthesized(left)
                if left.type == "identifier":
                    scope.assign(self.name(left), value.known, inferred=value.type)
                else:
                    yield self.visit(left, names, scope)
            return UNKNOWN
        if kind == "binary_expression":
            op = node.child_by_field_name("operator")
            if op and op.type in {"&&", "||"}:
                if left := node.child_by_field_name("left"):
                    yield self.visit(left, names, scope)
                if right := node.child_by_field_name("right"):
                    branch = scope.fork()
                    if (yield self.visit(right, names, branch)) is not None:
                        scope.join([scope.fork(), branch])
                return UNKNOWN
        if kind == "if_expression":
            test = node.child_by_field_name("condition")
            condition = scope.block()
            if test:
                yield self.condition(test, names, condition)
            arms = [node.child_by_field_name(k) for k in ("consequence", "alternative")]
            branches = []
            for arm in arms:
                branch = scope.fork()
                local = branch.block()
                if arm == arms[0]:
                    for name, binding in condition.names().items():
                        local.bind(name, binding)
                value = (yield self.visit(arm, names, local)) if arm else UNKNOWN
                if value is not None:
                    branches.append((branch, value))
            return join_arms(scope, branches)
        if kind == "match_expression":
            if subject := node.child_by_field_name("value"):
                yield self.visit(subject, names, scope)
            branches = []
            if body := node.child_by_field_name("body"):
                for arm in body.named_children:
                    if arm.type != "match_arm":
                        continue
                    branch = scope.fork()
                    local = branch.block()
                    pattern = arm.child_by_field_name("pattern")
                    self.bind(local, pattern)
                    if pattern and (guard := pattern.child_by_field_name("condition")):
                        yield self.visit(guard, names, local)
                    if expr := arm.child_by_field_name("value"):
                        value = yield self.visit(expr, names, local)
                        if value is not None:
                            branches.append((branch, value))
            return join_arms(scope, branches)
        if kind in {"for_expression", "while_expression", "loop_expression"}:
            # A later iteration may see a value from the previous one.
            scope.invalidate(
                names_between(self.resolver.writes, node.start_byte, node.end_byte)
            )
            test = node.child_by_field_name("condition") or node.child_by_field_name(
                "value"
            )
            branch = scope.fork()
            local = branch.block()
            if test:
                yield self.condition(test, names, local)
            self.bind(local, node.child_by_field_name("pattern"))
            if body := node.child_by_field_name("body"):
                yield self.visit(body, names, local)
            scope.join([scope.fork(), branch])
            return UNKNOWN
        if kind == "call_expression":
            return (yield self.call(node, names, scope))
        if kind in {"identifier", "scoped_identifier"}:
            if kind == "identifier" and isinstance(
                value := scope.lookup(self.name(node)), Value
            ):
                return value
            if symbol := self.target(node, names, scope):
                return self.record(node, symbol, Syntax.REFERENCE)
            return UNKNOWN
        if kind in {
            "const_item",
            "static_item",
            "let_condition",
            "reference_expression",
        }:
            if expr := node.child_by_field_name("value"):
                value = yield self.visit(expr, names, scope)
                if kind == "reference_expression" and any(
                    c.type == "mutable_specifier" for c in node.named_children
                ):
                    target = unparenthesized(expr)
                    if target.type == "identifier":
                        scope.assign(self.name(target), None)
                return value
            return UNKNOWN
        if kind in {"expression_statement", "parenthesized_expression", "else_clause"}:
            for child in node.named_children:
                if child.type not in COMMENTS:
                    return (yield self.visit(child, names, scope))
            return UNKNOWN
        for child in node.named_children:
            yield self.visit(child, names, scope)
        return UNKNOWN
