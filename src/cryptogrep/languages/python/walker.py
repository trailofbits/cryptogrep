"""
The Python walker: walks one file in the order its code runs, tracking what
names refer to, and records a usage site for each expression that names a
catalog symbol.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

import tree_sitter

from ...catalog import Catalog
from ...model import Location, SourceFile, Symbol, UsageSite
from ...scopes import (
    UNKNOWN,
    LocalFunction,
    LocalType,
    Module,
    Scope,
    Type,
    Value,
)
from ...treesitter import node_text

# Methods and fields are named `Type.member`.
SEPARATOR = "."

# What an expression names: a catalog symbol, a module, or a function or
# class of the scanned file.
Referent = Symbol | Module | LocalType | LocalFunction | None


@dataclass(frozen=True)
class Evaluated:
    """What an expression names, if anything, and the type of its value."""

    referent: Referent = None
    type: Type | None = None


NOTHING = Evaluated()


def _field(node: tree_sitter.Node, name: str) -> tree_sitter.Node | None:
    return node.child_by_field_name(name)


def _fields(node: tree_sitter.Node, name: str) -> list[tree_sitter.Node]:
    return node.children_by_field_name(name)


def _single_path(binding: object) -> str | None:
    """The module path of a binding to exactly one module, e.g. `typing.cast`."""
    if isinstance(binding, Module) and len(binding.paths) == 1:
        return next(iter(binding.paths))
    return None


class Walker:
    """
    Walks one Python file. Statements are walked in the order they run;
    function bodies run later than the code around them, so they are walked
    after it, in scopes that see the enclosing scopes' history.
    """

    def __init__(self, file: SourceFile, data: bytes, catalog: Catalog) -> None:
        self.file = file
        self.data = data
        self.catalog = catalog
        self.sites: list[UsageSite] = []
        # Modules imported with `from m import *`.
        self.star_modules: frozenset[str] = frozenset()
        # Function bodies waiting to be walked, in the order they were defined.
        self.deferred: list[Callable[[], None]] = []

    def text(self, node: tree_sitter.Node) -> str:
        return node_text(self.data, node)

    # Statements.

    def module(self, root: tree_sitter.Node) -> None:
        scope = Scope()
        self.block(root.named_children, scope)
        self.drain()

    def drain(self) -> None:
        """Walks the deferred function bodies, and those they define."""
        index = 0
        while index < len(self.deferred):
            self.deferred[index]()
            index += 1
        self.deferred.clear()

    def block(self, nodes: list[tree_sitter.Node], scope: Scope) -> None:
        for node in nodes:
            self.statement(node, scope)

    def statement(self, node: tree_sitter.Node, scope: Scope) -> None:
        kind = node.type
        if kind == "import_statement":
            self.import_statement(node, scope)
        elif kind == "import_from_statement":
            self.import_from(node, scope)
        elif kind == "assignment":
            self.assignment(node, scope)
        elif kind == "function_definition":
            self.function_definition(node, scope)
        elif kind == "block":
            self.block(node.named_children, scope)
        elif kind in ("comment", "future_import_statement"):
            pass
        else:
            self.evaluate(node, scope)

    def import_statement(self, node: tree_sitter.Node, scope: Scope) -> None:
        for name in _fields(node, "name"):
            if name.type == "aliased_import":
                path = _field(name, "name")
                alias = _field(name, "alias")
                if path is not None and alias is not None:
                    scope.bind(self.text(alias), Module(frozenset({self.text(path)})))
            else:
                # `import a.b.c` binds `a`.
                top = self.text(name).split(".")[0]
                scope.bind(top, Module(frozenset({top})))

    def import_from(self, node: tree_sitter.Node, scope: Scope) -> None:
        module_node = _field(node, "module_name")
        relative = module_node is None or module_node.type == "relative_import"
        module = "" if module_node is None else self.text(module_node)
        if any(child.type == "wildcard_import" for child in node.children):
            if not relative:
                self.star_modules |= {module}
            return
        for name in _fields(node, "name"):
            imported = name
            bound = name
            if name.type == "aliased_import":
                imported = _field(name, "name") or name
                bound = _field(name, "alias") or name
            if relative:
                # A module of the scanned project.
                scope.bind(self.text(bound), UNKNOWN)
                continue
            scope.bind(
                self.text(bound), self.module_member(module, self.text(imported))
            )

    def module_member(self, module: str, name: str) -> Symbol | Module:
        """
        What `name` in `module` is, as Python looks it up: an attribute of the
        module if a catalog knows it, and otherwise a submodule.
        """
        symbol = Symbol(name, frozenset({module}))
        if self.catalog.declares(symbol) or self.catalog.field_type(symbol):
            return symbol
        return Module(frozenset({f"{module}.{name}"}))

    def assignment(self, node: tree_sitter.Node, scope: Scope) -> None:
        left = _field(node, "left")
        right = _field(node, "right")
        value = self.evaluate(right, scope) if right is not None else NOTHING
        if left is None:
            return
        if left.type == "identifier":
            scope.bind(self.text(left), self.binding(value))
        else:
            self.walk(left, scope)

    def binding(self, value: Evaluated) -> Module | Symbol | Value:
        """What a name assigned `value` refers to."""
        referent = value.referent
        if isinstance(referent, Module):
            return referent
        if isinstance(referent, Symbol) and (
            self.catalog.is_type(referent) or self.catalog.field_type(referent) is None
        ):
            # A function or class named without calling it: an alias.
            return referent
        return Value(value.type)

    def function_definition(self, node: tree_sitter.Node, scope: Scope) -> None:
        name = _field(node, "name")
        if name is not None:
            scope.bind(self.text(name), UNKNOWN)
        body = _field(node, "body")
        if body is not None:
            self.deferred.append(lambda: self.block(body.named_children, Scope(scope)))

    # Expressions.

    def walk(self, node: tree_sitter.Node, scope: Scope) -> None:
        """Walks the expressions in `node` for sites."""
        for child in node.named_children:
            self.evaluate(child, scope)

    def evaluate(self, node: tree_sitter.Node, scope: Scope) -> Evaluated:
        kind = node.type
        if kind == "identifier":
            return self.identifier(node, scope)
        if kind == "attribute":
            return self.attribute(node, scope)
        if kind == "call":
            return self.call(node, scope)
        self.walk(node, scope)
        return NOTHING

    def identifier(self, node: tree_sitter.Node, scope: Scope) -> Evaluated:
        name = self.text(node)
        binding = scope.lookup(name)
        if binding is None and self.star_modules:
            symbol = Symbol(name, self.star_modules)
            if self.catalog.declares(symbol):
                binding = symbol
        if isinstance(binding, Symbol):
            return self.named(binding, node)
        if isinstance(binding, Value):
            return Evaluated(None, binding.type)
        if isinstance(binding, (Module, LocalType, LocalFunction)):
            return Evaluated(binding)
        return NOTHING

    def named(self, symbol: Symbol, node: tree_sitter.Node) -> Evaluated:
        """`node` names the catalog symbol `symbol`."""
        if self.catalog.declares(symbol):
            self.record(symbol, node)
        return Evaluated(symbol, self.catalog.field_type(symbol))

    def attribute(self, node: tree_sitter.Node, scope: Scope) -> Evaluated:
        operand = _field(node, "object")
        name = _field(node, "attribute")
        if operand is None or name is None:
            return NOTHING
        return self.member(self.evaluate(operand, scope), self.text(name), node)

    def member(self, owner: Evaluated, name: str, node: tree_sitter.Node) -> Evaluated:
        """The attribute `name` of `owner`; `node` names it."""
        if isinstance(owner.referent, Module):
            paths = owner.referent.paths
            symbol = Symbol(name, paths)
            if self.catalog.declares(symbol) or self.catalog.field_type(symbol):
                return self.named(symbol, node)
            return Evaluated(Module(frozenset(f"{p}.{name}" for p in paths)))
        return NOTHING

    def call(self, node: tree_sitter.Node, scope: Scope) -> Evaluated:
        function = _field(node, "function")
        arguments = _field(node, "arguments")
        values = [] if arguments is None else arguments.named_children
        if function is None:
            return NOTHING
        if function.type == "identifier" and scope.lookup(self.text(function)) is None:
            builtin = self.builtin(self.text(function), node, values, scope)
            if builtin is not None:
                return builtin
        callee = self.evaluate(function, scope)
        for value in values:
            self.evaluate(value, scope)
        if _single_path(callee.referent) == "importlib.import_module":
            return self.imported(values, top=False)
        return NOTHING

    def builtin(
        self,
        name: str,
        node: tree_sitter.Node,
        arguments: list[tree_sitter.Node],
        scope: Scope,
    ) -> Evaluated | None:
        """A call of the built-in function `name`, if the walker knows it."""
        if name == "__import__":
            for argument in arguments:
                self.evaluate(argument, scope)
            return self.imported(arguments, top=True)
        if name == "getattr" and len(arguments) >= 2:
            owner = self.evaluate(arguments[0], scope)
            for argument in arguments[1:]:
                self.evaluate(argument, scope)
            attribute = self.string(arguments[1])
            if attribute is None:
                return NOTHING
            return self.member(owner, attribute, node)
        return None

    def imported(self, arguments: list[tree_sitter.Node], top: bool) -> Evaluated:
        """
        The module that `import_module(name)` or `__import__(name)` (`top`,
        which returns the top-level package) imports, if `name` is a literal.
        """
        if len(arguments) != 1 or (name := self.string(arguments[0])) is None:
            return NOTHING
        return Evaluated(Module(frozenset({name.split(".")[0] if top else name})))

    def string(self, node: tree_sitter.Node) -> str | None:
        """The value of a plain string literal without escapes, e.g. `"md5"`."""
        if node.type != "string" or len(node.named_children) != 3:
            return None
        start, content, end = node.named_children
        prefix = self.text(start).lower()
        if content.type != "string_content" or content.named_children:
            return None
        if any(letter in prefix for letter in "bf"):
            return None
        return self.text(content)

    def record(self, symbol: Symbol, node: tree_sitter.Node) -> int:
        """Records a site at `node`; returns its index."""
        self.sites.append(
            UsageSite(
                target=symbol,
                text=self.text(node),
                location=Location.from_node(self.file, self.data, node),
            )
        )
        return len(self.sites) - 1
