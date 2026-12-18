"""
The Kotlin walker tracks local values in lexical scopes and records a
usage site for each expression or type that names a catalog symbol.

Code nests deeper than recursion allows (lambdas in lambdas, long call
chains), so the walk is made of generators that yield the parts they need
done first (`_Task`), run from a stack (`Walker.complete`).
"""

from __future__ import annotations

import dataclasses
from collections.abc import Callable, Generator
from dataclasses import dataclass, field
from functools import partial
from typing import Any, Generic, TypeVar

import tree_sitter

from ...catalog import Catalog
from ...model import (
    MAX_LITERAL,
    Argument,
    ArrayValue,
    Literal,
    Location,
    SiteValue,
    SourceFile,
    Symbol,
    Syntax,
    UsageSite,
)
from ...scopes import (
    UNKNOWN,
    Binding,
    LocalFunction,
    LocalType,
    ReturnLinks,
    Scope,
    Type,
    Value,
    arithmetic,
    find_member,
    join_types,
)
from ...treesitter import node_text
from .literals import integer_value, unescaped
from .names import SEPARATOR, Names
from .properties import getter_names, setter_name

T = TypeVar("T")
Node = tree_sitter.Node
NodeKey = tuple[int, int]

# Type names live apart from other names in a scope: `#Cipher`.
TYPE = "#"
# The declared type of a local variable, which an assignment falls back to
# when the assigned value's type is unknown: `=c`.
DECLARED = "="

TYPE_DECLARATIONS = frozenset(
    {"class_declaration", "object_declaration", "companion_object"}
)
# Nodes that are never walked: comments, annotations (their arguments name
# no use) and modifiers, which hold annotations.
SKIPPED = frozenset(
    {
        "line_comment",
        "multiline_comment",
        "shebang_line",
        "file_annotation",
        "annotation",
        "modifiers",
        "type_modifiers",
        "parameter_modifiers",
        "package_header",
        "import_list",
        "import_header",
        "label",
    }
)
# Nodes that name a type.
TYPE_NODES = frozenset(
    {
        "user_type",
        "nullable_type",
        "non_nullable_type",
        "function_type",
        "parenthesized_type",
        "type_projection",
        "dynamic",
    }
)


class _Task(Generic[T]):
    """
    A part of the walk that another part needs done before it continues.
    Each part is a generator that yields the tasks it needs, and the
    generators are run from a stack (`Walker.complete`). `result` is what
    `steps` returned.
    """

    result: T

    def __init__(self, steps: Steps[T]) -> None:
        self.steps = steps


# A part of the walk that returns a T.
Steps = Generator[_Task[Any], None, T]


def _nested(steps: Steps[T]) -> Steps[T]:
    """Has `steps` done as a task of its own; returns its result."""
    task = _Task(steps)
    yield task
    return task.result


@dataclass(eq=False)
class KotlinType(LocalType):
    """
    A class, interface, object, companion object or object expression of
    the scanned file: its nested types, the scope of its body, the catalog
    class its supertype list constructs, its companion object, its
    declaration and its body. An object's name is also its value.
    """

    types: dict[str, KotlinType] = field(default_factory=dict)
    constants: dict[str, Argument] = field(default_factory=dict)
    scope: Scope = field(default_factory=Scope)
    superclass: Type | None = None
    companion: KotlinType | None = None
    is_object: bool = False
    node: Node | None = None
    body: Node | None = None


@dataclass(frozen=True)
class Receiver:
    """
    An implicit receiver of the code in a scope: the class whose body it
    is, the receiver of an extension function, or of a lambda with a
    receiver (`apply { … }`). `labels` name it in `this@label`, and
    `value` is its value when it is a site's.
    """

    type: Type | None
    labels: frozenset[str] = frozenset()
    value: SiteValue | None = None


@dataclass(frozen=True)
class Package:
    """A name that is a package prefix: `javax.crypto` in a dotted name."""

    name: str


@dataclass(frozen=True)
class TypeName:
    """A name that names a type, as the qualifier of a static member."""

    type: Type | None


@dataclass(frozen=True)
class Getter:
    """A Java getter read as a Kotlin property: `c.iv` calls `Cipher.getIV`."""

    symbol: Symbol


@dataclass(frozen=True)
class Super:
    """`super` or `super<T>`: the members of the bases of the enclosing class."""

    types: tuple[Type, ...]


@dataclass(eq=False)
class Extension:
    """
    An extension function of the file: the type it extends and its result
    type, filled in once its body is walked when it is not declared.
    """

    receiver: Type | None
    result: Type | None


@dataclass(frozen=True)
class ClassLiteral:
    """`X::class`: `X::class.java` is the `Class` object, the site of `X`."""

    site: SiteValue | None


# What a name in an expression refers to.
Ref = Value | TypeName | Package | ClassLiteral | Super

# Standard library functions with a lambda that the walker knows (language
# knowledge): those called on a receiver and those called without one.
SCOPE_FUNCTIONS = frozenset(
    {"let", "also", "apply", "run", "use", "takeIf", "takeUnless"}
)
UNQUALIFIED_SCOPE_FUNCTIONS = frozenset({"with", "run", "lazy"})
# Those whose lambda has the value as `it`, and as `this`.
IT_FUNCTIONS = frozenset({"let", "also", "use", "takeIf", "takeUnless"})
THIS_FUNCTIONS = frozenset({"apply", "run", "with"})
# Those whose result is the value they are called on.
SELF_RESULTS = frozenset({"also", "apply", "takeIf", "takeUnless"})


def _key(node: Node) -> NodeKey:
    return (node.start_byte, node.end_byte)


def _named(node: Node | None) -> list[Node]:
    if node is None:
        return []
    return [child for child in node.named_children if child.type not in SKIPPED]


def _child(node: Node | None, kind: str) -> Node | None:
    """The first named child of `node` of type `kind`."""
    if node is None:
        return None
    return next((c for c in node.named_children if c.type == kind), None)


def _modifiers(node: Node) -> set[str]:
    """The modifier keywords of a declaration: `const`, `open`, `private`, …"""
    found: set[str] = set()
    for modifiers in node.children:
        if modifiers.type == "modifiers":
            for modifier in modifiers.named_children:
                found.update(token.type for token in modifier.children)
    return found


# The type of an expression that never completes (`return`, `throw`): it
# joins with any other type as that type.
NOTHING = LocalType("Nothing")


def _real(found: Type | None) -> Type | None:
    """`found`, unknown if it is the type of an expression that never completes."""
    return None if found is NOTHING else found


def _join(types: list[Type | None]) -> Type | None:
    """
    The type of `if`, `when`, `?:` or `try` with branches of `types`:
    their common type, leaving out branches that never complete.
    """
    found = [t for t in types if t is not NOTHING]
    if not found:
        return NOTHING if types else None
    joined = found[0]
    for other in found[1:]:
        joined = join_types(joined, other)
    return joined


JUMPS = frozenset({"return", "throw", "break", "continue"})


def _completes(node: Node) -> bool:
    """
    Whether the statement or body `node` may complete normally. Only plain
    cases are recognised as not completing: `return`, `throw`, `break` and
    `continue`, a block that ends in one, and an `if` whose branches both
    end so.
    """
    current = node
    while True:
        kind = current.type
        if kind == "jump_expression":
            return _operator(current).split("@")[0] not in JUMPS
        if kind in ("control_structure_body", "statements"):
            children = _named(current)
            if not children:
                return True
            current = children[-1]
        elif kind == "if_expression":
            consequence = current.child_by_field_name("consequence")
            alternative = current.child_by_field_name("alternative")
            if consequence is None or alternative is None or _completes(consequence):
                return True
            current = alternative
        else:
            return True


def _operator(node: Node) -> str:
    """The first anonymous child of `node`: an operator or a keyword."""
    return next((c.type for c in node.children if not c.is_named), "")


INTEGERS = frozenset({"integer_literal", "hex_literal", "bin_literal"})


def assigned_in(node: Node, text: Callable[[Node], str]) -> frozenset[str]:
    """
    The names that code under `node` assigns to or updates (`x = …`,
    `x += …`, `x++`), lambdas and local declarations included.
    """
    names: set[str] = set()
    stack = [node]
    while stack:
        current = stack.pop()
        target: Node | None = None
        if current.type == "assignment":
            assignable = next(iter(_named(current)), None)
            parts = _named(assignable)
            if len(parts) == 1:
                target = parts[0]
        elif current.type in ("postfix_expression", "prefix_expression"):
            if _tokens(current) in ("++", "--"):
                target = next(iter(_named(current)), None)
        if target is not None and target.type == "simple_identifier":
            names.add(text(target))
        stack.extend(current.named_children)
    return frozenset(names)


def captured(node: Node, text: Callable[[Node], str]) -> frozenset[str]:
    """Writes in deferred bodies may affect a later read of an outer var."""
    names = set()
    stack = list(node.named_children)
    while stack:
        child = stack.pop()
        if child.type in (
            "lambda_literal",
            "function_declaration",
            "anonymous_function",
        ):
            body = _child(child, "statements") or _child(
                _child(child, "function_body"), "statements"
            )
            own = set()
            if not body:
                names.update(assigned_in(child, text))
            for item in _named(body):
                names.update(assigned_in(item, text) - own)
                if item.type == "property_declaration":
                    ident = _child(
                        _child(item, "variable_declaration"), "simple_identifier"
                    )
                    if ident:
                        own.add(text(ident))

        else:
            stack.extend(child.named_children)
    return frozenset(names)


def _tokens(node: Node) -> str:
    """The anonymous children of `node` joined: its operator (`!is`, `+=`)."""
    return "".join(c.type for c in node.children if not c.is_named)


def _joined(values: list[Literal | None]) -> Literal | None:
    """
    Values joined with `+` as Kotlin does it, left to right: known only if
    every value is, and only once a string joins them (`1 + 2` adds).
    """
    if not values or any(v is None for v in values):
        return None
    result: str | int | None = None
    for value in values:
        assert value is not None
        if result is None:
            result = value.value
        elif isinstance(result, str):
            result = f"{result}{value.value}"
        elif isinstance(value.value, int):
            added = arithmetic(Literal(result), "+", value, 2147483647)
            if not added:
                return None
            result = added.value
        else:
            return None
        if isinstance(result, str) and len(result) > MAX_LITERAL:
            return None
    return Literal(result) if result is not None else None


class Walker:
    """
    Walks one Kotlin file. The types, functions and properties a file
    declares are known before any code is walked, since Kotlin code can use
    them before their declarations: first the declarations, then the
    initial values of properties and the file's top-level code, then the
    bodies of functions.
    """

    def __init__(
        self, file: SourceFile, data: bytes, catalog: Catalog, names: Names
    ) -> None:
        self.file = file
        self.data = data
        self.catalog = catalog
        self.names = names
        self.sites: list[UsageSite] = []
        self.links = ReturnLinks()
        # The known value of each walked expression that has one.
        self.values: dict[NodeKey, Argument] = {}
        # The implicit receiver of each scope that has one, by the scope.
        # Each scope is kept with its entry: a scope that is dropped would
        # let a new one get its id.
        self.receivers: dict[object, Receiver] = {}
        # Bodies walked after the code that sets up the file's names, those
        # that give a function its result type first.
        self.deferred: list[Callable[[], Steps[None]]] = []
        self.inferred: list[Callable[[], Steps[None]]] = []
        # The extension functions declared in each scope, by the scope and
        # their name.
        self.extensions: dict[int, tuple[Scope, dict[str, list[Extension]]]] = {}
        self.declared_extensions: dict[NodeKey, Extension] = {}
        # The names assigned in the function being walked: its local `var`s
        # with these names are not known.
        self.assigned: frozenset[str] = frozenset()
        self.changed: frozenset[str] = frozenset()
        # The types of the initial values of constants walked before the
        # rest of the file, by the initial value.
        self.walked: dict[NodeKey, Type | None] = {}

    def text(self, node: Node) -> str:
        return node_text(self.data, node)

    def receiver_of(self, scope: Scope) -> Receiver | None:
        """The implicit receiver of the code in `scope`, if it has one."""
        return self.receivers.get(scope.identity)

    def complete(self, steps: Steps[T]) -> T:
        """Runs `steps` and the tasks it yields, from a stack (see `_Task`)."""
        task = _Task(steps)
        stack: list[_Task[Any]] = [task]
        while stack:
            current = stack[-1]
            try:
                stack.append(next(current.steps))
            except StopIteration as stop:
                current.result = stop.value
                stack.pop()
        return task.result

    # Sites.

    def record(
        self,
        symbol: Symbol,
        start: Node,
        end: Node | None = None,
        receiver: SiteValue | None = None,
        key: Node | None = None,
    ) -> SiteValue:
        """
        Records a site from `start` to `end` (default `start`); `key` (by
        default `start`) then has the site's value.
        """
        end = end or start
        first = Location.from_node(self.file, self.data, start)
        last = Location.from_node(self.file, self.data, end)
        location = dataclasses.replace(
            first, end_line=last.end_line, end_column=last.end_column
        )
        self.sites.append(
            UsageSite(
                syntax=Syntax.REFERENCE,
                target=symbol,
                text=self.data[start.start_byte : end.end_byte].decode(
                    "utf-8", errors="replace"
                ),
                location=location,
                receiver=receiver,
            )
        )
        value = SiteValue(len(self.sites) - 1)
        self.values[_key(key or start)] = value
        return value

    def construct(self, site: SiteValue) -> None:
        self.sites[site.site] = dataclasses.replace(
            self.sites[site.site], construction=True
        )

    def arguments(
        self,
        site: SiteValue,
        values: list[Argument | None],
        *,
        syntax: Syntax = Syntax.CALL,
    ) -> None:
        while values and values[-1] is None:
            values.pop()
        self.sites[site.site] = dataclasses.replace(
            self.sites[site.site], arguments=tuple(values), syntax=syntax
        )

    def hint(self, value: Argument | None) -> str | int | Symbol | None:
        """An argument value as `Catalog.returns` takes it."""
        if isinstance(value, Literal):
            return value.value
        if isinstance(value, SiteValue):
            return self.sites[value.site].target
        return None

    # The file and its declarations.

    def program(self, root: Node) -> None:
        scope = Scope()
        nodes = _named(root)
        declared = self.declare(nodes, scope, "")
        for cls in declared:
            self.fill(cls)
        self.declare_functions(nodes, scope)
        self.prepare(nodes, scope, declared)
        self.assigned = assigned_in(root, self.text)
        self.complete(self.top_level(nodes, scope))
        while self.inferred or self.deferred:
            pending = [*self.inferred, *self.deferred]
            self.inferred, self.deferred = [], []
            for steps in pending:
                self.complete(steps())

        self.links.resolve(self.sites)

    def declare(self, nodes: list[Node], scope: Scope, outer: str) -> list[KotlinType]:
        """
        Declares the types and type aliases among `nodes` in `scope`, with
        their nested types; their members are filled in by `fill`.
        """
        declared = [
            self.declare_type(node, scope, outer)
            for node in nodes
            if node.type in TYPE_DECLARATIONS
        ]
        for node in nodes:
            if node.type == "type_alias":
                self.alias(node, scope, record=False)
        return declared

    def declare_type(self, node: Node, parent: Scope, outer: str) -> KotlinType:
        name_node = _child(node, "type_identifier")
        if node.type == "companion_object":
            simple = self.text(name_node) if name_node is not None else "Companion"
        else:
            simple = self.text(name_node) if name_node is not None else ""
        name = f"{outer}.{simple}" if outer else simple
        body = _child(node, "class_body") or _child(node, "enum_class_body")
        cls = KotlinType(
            name=name,
            scope=Scope(parent),
            is_object=node.type != "class_declaration",
            node=node,
            body=body,
        )
        self.receivers[cls.scope.identity] = Receiver(cls, frozenset({simple}))
        if simple:
            parent.bind(TYPE + simple, cls)
        self.declare_type_parameters(node, cls.scope)
        for member in _named(body):
            if member.type in TYPE_DECLARATIONS:
                nested = self.declare_type(member, cls.scope, name)
                nested_name = nested.name.rpartition(".")[2]
                cls.types[nested_name] = nested
                if member.type == "companion_object":
                    cls.companion = nested
            elif member.type == "type_alias":
                self.alias(member, cls.scope, record=False)
        return cls

    def declare_type_parameters(self, node: Node, scope: Scope) -> None:
        """Binds type parameters to member-less types until `bound_types`."""
        for parameter in _named(_child(node, "type_parameters")):
            name = _child(parameter, "type_identifier")
            if name is not None:
                scope.bind(TYPE + self.text(name), LocalType(self.text(name)))

    def bound_types(self, node: Node, scope: Scope) -> None:
        """
        Gives each type parameter the members of its bound: `<T : Key>` has
        at least `Key`'s members, as does `where T : Key`.
        """
        bounds: list[tuple[Node, Node]] = []
        for parameter in _named(_child(node, "type_parameters")):
            name = _child(parameter, "type_identifier")
            bound = next((c for c in _named(parameter) if c.type in TYPE_NODES), None)
            if name is not None and bound is not None:
                bounds.append((name, bound))
        for constraint in _named(_child(node, "type_constraints")):
            name = _child(constraint, "type_identifier")
            bound = next((c for c in _named(constraint) if c.type in TYPE_NODES), None)
            if name is not None and bound is not None:
                bounds.append((name, bound))
        for name, bound in bounds:
            binding = scope.lookup(TYPE + self.text(name))
            if isinstance(binding, LocalType) and not binding.embedded:
                found = self.type_of(bound, scope, record=False)
                if found is not None:
                    binding.embedded = [found]

    def alias(self, node: Node, scope: Scope, record: bool) -> None:
        """`typealias C = javax.crypto.Cipher`: `C` names the type."""
        name = _child(node, "type_identifier")
        target = next((c for c in _named(node) if c.type in TYPE_NODES), None)
        if name is None or target is None:
            return
        found = self.type_of(target, scope, record)
        if found is not None and not record:
            scope.bind(TYPE + self.text(name), found)

    def fill(self, cls: KotlinType) -> None:
        """Fills in the bases, properties and functions of `cls`, nested types too."""
        scope = cls.scope
        node = cls.node
        if node is not None:
            self.bound_types(node, scope)
            for specifier in _named(node):
                if specifier.type != "delegation_specifier":
                    continue
                inner = next(iter(_named(specifier)), None)
                if inner is None:
                    continue
                type_node = inner
                if inner.type in ("constructor_invocation", "explicit_delegation"):
                    type_node = next(
                        (c for c in _named(inner) if c.type in TYPE_NODES), inner
                    )
                found = self.type_of(type_node, scope, record=False)
                if found is None:
                    continue
                cls.embedded.append(found)
                if inner.type == "constructor_invocation":
                    cls.superclass = found
            for parameter in _named(_child(node, "primary_constructor")):
                if parameter.type != "class_parameter":
                    continue
                if _child(parameter, "binding_pattern_kind") is None:
                    continue
                name = _child(parameter, "simple_identifier")
                type_node = next(
                    (c for c in _named(parameter) if c.type in TYPE_NODES), None
                )
                if name is not None:
                    found = None
                    if type_node is not None:
                        found = self.type_of(type_node, scope, record=False)
                    cls.fields[self.text(name)] = found
        for member in _named(cls.body):
            kind = member.type
            if kind == "property_declaration":
                declaration = _child(member, "variable_declaration")
                if declaration is None or member.child_by_field_name("receiver"):
                    continue
                name = _child(declaration, "simple_identifier")
                type_node = next(
                    (c for c in _named(declaration) if c.type in TYPE_NODES), None
                )
                if name is not None:
                    found = None
                    if type_node is not None:
                        found = self.type_of(type_node, scope, record=False)
                    cls.fields[self.text(name)] = found
            elif kind == "function_declaration":
                if member.child_by_field_name("receiver") is not None:
                    self.declare_extension(member, scope)
                    continue
                name = _child(member, "simple_identifier")
                if name is not None:
                    self.add_method(
                        cls, self.text(name), self.result_type(member, scope), member
                    )
            elif kind == "enum_entry":
                name = _child(member, "simple_identifier")
                if name is not None:
                    cls.fields[self.text(name)] = cls
        for nested in cls.types.values():
            self.fill(nested)

    def result_type(self, node: Node, scope: Scope) -> Type | None:
        """The declared result type of a function declaration, if any."""
        inner = Scope(scope)
        self.declare_type_parameters(node, inner)
        type_node = next((c for c in _named(node) if c.type in TYPE_NODES), None)
        if type_node is None:
            return None
        return self.type_of(type_node, inner, record=False)

    def add_method(
        self, cls: LocalType, name: str, found: Type | None, node: Node
    ) -> None:
        existing = cls.methods.get(name)
        if existing is not None and existing.returns != (found,):
            # Overloads with different result types.
            found = None
        cls.methods[name] = self.local_function(node, found, existing)

    def local_function(
        self, node: Node, found: Type | None, existing: Binding | None
    ) -> LocalFunction:
        unique = existing is None and not _named(
            _child(node, "function_value_parameters")
        )
        if _modifiers(node) & {"open", "override", "abstract", "suspend"}:
            unique = False
        return LocalFunction((found,), declaration=node.start_byte if unique else None)

    def declare_functions(self, nodes: list[Node], scope: Scope) -> None:
        """Binds the functions among `nodes`, of the file or of a block."""
        for node in nodes:
            if node.type == "function_declaration":
                if node.child_by_field_name("receiver") is not None:
                    self.declare_extension(node, scope)
                    continue
                name = _child(node, "simple_identifier")
                if name is None:
                    continue
                found = self.result_type(node, scope)
                existing = scope.get(self.text(name))
                if isinstance(existing, LocalFunction) and existing.returns != (found,):
                    found = None
                scope.bind(self.text(name), self.local_function(node, found, existing))

    def declare_extension(self, node: Node, scope: Scope) -> Extension | None:
        """Declares the extension function `node` in `scope`."""
        name = _child(node, "simple_identifier")
        receiver = node.child_by_field_name("receiver")
        if name is None or receiver is None:
            return None
        inner = Scope(scope)
        self.declare_type_parameters(node, inner)
        receiver_type = next(iter(_named(receiver)), None)
        found = None
        if receiver_type is not None:
            found = self.type_of(receiver_type, inner, record=False)
        extension = Extension(found, self.result_type(node, scope))
        declared = self.extensions.setdefault(id(scope), (scope, {}))[1]
        declared.setdefault(self.text(name), []).append(extension)
        self.declared_extensions[_key(node)] = extension
        return extension

    def extension(
        self, owner: Type | None, name: str, scope: Scope
    ) -> Extension | None:
        """
        The extension function `name` of the file that a value of type
        `owner` has, seen from `scope`: the innermost that extends `owner`
        or one of its bases.
        """
        current: Scope | None = scope
        while current is not None:
            for found in self.extensions.get(id(current), (current, {}))[1].get(
                name, []
            ):
                if self.extends(owner, found.receiver):
                    return found
            current = current.parent
        return None

    def extends(self, owner: Type | None, receiver: Type | None) -> bool:
        """Whether a value of type `owner` has the extensions of `receiver`."""
        if receiver is None or owner is None:
            return False
        if isinstance(receiver, LocalType) and not isinstance(receiver, KotlinType):
            # A type parameter: any type, within its bound.
            return not receiver.embedded or any(
                self.extends(owner, bound) for bound in receiver.embedded
            )
        queue: list[Type] = [owner]
        seen: set[int] = set()
        while queue:
            current = queue.pop(0)
            if current == receiver or current is receiver:
                return True
            if id(current) in seen:
                continue
            seen.add(id(current))
            if isinstance(current, Symbol):
                queue.extend(self.catalog.bases(current))
            else:
                queue.extend(current.embedded)
        return False

    def shadowed(self, name: str, scope: Scope) -> bool:
        """
        Whether a function `name` of the file or an explicit import hides
        the standard library's: Kotlin would call that one instead.
        """
        if self.names.imports(name):
            return True
        current: Scope | None = scope
        while current is not None:
            if isinstance(current.get(name), LocalFunction):
                return True
            if name in self.extensions.get(id(current), (current, {}))[1]:
                return True
            current = current.parent
        return False

    # Constants.

    def prepare(
        self, nodes: list[Node], scope: Scope, declared: list[KotlinType]
    ) -> None:
        """
        Finds the values of the constants among `nodes` and of the types
        `declared` and their nested types, before any code is walked, since
        code may use a constant before its declaration. Constants may name
        constants declared later; a second pass finds those.
        """
        everything: list[KotlinType] = []
        pending = list(declared)
        while pending:
            cls = pending.pop(0)
            everything.append(cls)
            pending.extend(cls.types.values())
        for _ in range(2):
            self.find_constants(nodes, scope, None)
            for cls in everything:
                self.find_constants(_named(cls.body), cls.scope, cls)

    def find_constants(
        self, nodes: list[Node], scope: Scope, cls: KotlinType | None
    ) -> None:
        """
        Finds the values of the constant properties among `nodes`: `val`s
        that cannot be overridden and have no getter or delegate, with an
        initial value that is a literal, a constant, strings joined from
        them, or a library constant that is copied.
        """
        for node in nodes:
            if node.type != "property_declaration" or not self.is_constant(node):
                continue
            declaration = _child(node, "variable_declaration")
            name = _child(declaration, "simple_identifier")
            value = self.initial_value(node)
            if name is None or value is None:
                continue
            known = self.constant(value, scope)
            if known is None:
                known = self.copied_constant(value, scope)
            if known is None:
                continue
            text = self.text(name)
            if cls is not None:
                cls.constants[text] = known
            else:
                existing = scope.get(text)
                found = existing.type if isinstance(existing, Value) else None
                scope.bind(text, Value(found, known))

    def is_constant(self, node: Node) -> bool:
        """
        Whether the property declaration `node` is a `val` that cannot be
        overridden, without a getter, delegate or receiver.
        """
        modifiers = _modifiers(node)
        overridable = (
            "open" in modifiers
            or "abstract" in modifiers
            or ("override" in modifiers and "final" not in modifiers)
        )
        return (
            self.is_val(node)
            and not overridable
            and node.child_by_field_name("receiver") is None
            and _child(node, "variable_declaration") is not None
            and not any(
                c.type in ("getter", "setter", "property_delegate")
                for c in node.named_children
            )
        )

    def initial_value(self, node: Node) -> Node | None:
        """The initial value of a property declaration, if it has one."""
        return next(
            (
                c
                for c in _named(node)
                if c.type
                not in (
                    "binding_pattern_kind",
                    "variable_declaration",
                    "multi_variable_declaration",
                    "receiver_type",
                    "getter",
                    "setter",
                    "type_parameters",
                    "type_constraints",
                    "property_delegate",
                )
                and c != node.child_by_field_name("receiver")
            ),
            None,
        )

    def constant(self, node: Node, scope: Scope) -> Literal | SiteValue | None:
        """
        The value of a constant expression in `scope`, before code is
        walked: a literal, a template or strings joined from known parts,
        or a constant. A library constant has its catalog value only where
        strings are joined.
        """
        node = self.unwrap(node)
        if (
            node.type in ("multiplicative_expression", "additive_expression")
            and _tokens(node) != "+"
            and node.end_byte - node.start_byte < 512
        ):
            children = _named(node)
            if len(children) == 2:
                return arithmetic(
                    self.constant(children[0], scope),
                    _tokens(node),
                    self.constant(children[1], scope),
                    2147483647,
                )
        operands = self.concatenation(node)
        if operands is not None:
            return _joined([self.constant_part(o, scope) for o in operands])
        node = self.unwrap(node)
        if node.type == "string_literal":
            return self.string_literal(node, lambda n: self.constant_part(n, scope))
        number = self.number(node)
        if number is not None:
            return number
        if node.type in ("simple_identifier", "interpolated_identifier"):
            return self.constant_name(self.text(node), scope)
        if node.type == "navigation_expression":
            owner = next(iter(_named(node)), None)
            name = _child(_child(node, "navigation_suffix"), "simple_identifier")
            if owner is None or name is None:
                return None
            owners: list[Type] = []
            if owner.type == "this_expression":
                found = self.this(owner, scope)
                if isinstance(found, Value) and found.type is not None:
                    owners.append(found.type)
            elif owner.type == "simple_identifier":
                owners = self.static_owners(self.simple_type(self.text(owner), scope))
            for current in owners:
                if isinstance(current, KotlinType):
                    known = current.constants.get(self.text(name))
                    if isinstance(known, (Literal, SiteValue)):
                        return known
        return None

    def constant_part(self, node: Node, scope: Scope) -> Literal | None:
        """A part of strings joined in a constant: its value or a library value."""
        if node.type == "interpolated_expression":
            inner = next(iter(_named(node)), None)
            return None if inner is None else self.constant_part(inner, scope)
        value = self.constant(node, scope)
        if isinstance(value, Literal):
            return value
        if isinstance(value, SiteValue):
            return self.joined_value(value)
        return self.library_value(node, scope)

    def constant_name(self, name: str, scope: Scope) -> Literal | SiteValue | None:
        """The value of the constant `name` seen from `scope`, if it is one."""
        current: Scope | None = scope
        while current is not None:
            binding = current.get(name)
            if isinstance(binding, Value):
                known = binding.known
                return known if isinstance(known, (Literal, SiteValue)) else None
            receiver = self.receiver_of(current)
            if receiver is not None:
                for owner in self.implicit_owners(receiver):
                    if isinstance(owner, KotlinType) and name in owner.constants:
                        known = owner.constants[name]
                        return (
                            known if isinstance(known, (Literal, SiteValue)) else None
                        )
                    if isinstance(owner, LocalType) and name in owner.fields:
                        return None
            current = current.parent
        return None

    def copied_constant(self, node: Node, scope: Scope) -> SiteValue | None:
        """
        The site of the library constant that the initial value `node` of a
        constant copies (`val ALG = KeyProperties.KEY_ALGORITHM_AES`). The
        value is walked now, before the rest of the file, which may use the
        constant before its declaration.
        """
        inner = self.unwrap(node)
        if _key(node) not in self.walked:
            if self.library_value(inner, scope) is None:
                return None
            self.walked[_key(node)] = self.complete(self.evaluate(node, Scope(scope)))
        found = self.values.get(_key(inner))
        return found if isinstance(found, SiteValue) else None

    def library_value(self, node: Node, scope: Scope) -> Literal | None:
        """
        The catalog value of the library constant that `node` names before
        it is walked: an imported constant, or a constant of a type named by
        a simple, dotted or fully qualified name.
        """
        node = self.unwrap(node)
        symbol: Symbol | None = None
        if node.type in ("simple_identifier", "interpolated_identifier"):
            name = self.text(node)
            if self.constant_name(name, scope) is None:
                symbol = self.names.lookup(name)
        elif node.type == "navigation_expression":
            parts = self.dotted_parts(node)
            if parts is None or len(parts) < 2:
                return None
            owner = self.dotted_type(parts[:-1], scope)
            if isinstance(owner, Symbol):
                symbol = find_member(self.catalog, owner, parts[-1], SEPARATOR)
        value = None if symbol is None else self.catalog.value(symbol)
        return None if value is None else Literal(value)

    def dotted_parts(self, node: Node) -> list[str] | None:
        """The names of `a.b.c` written as names and member accesses."""
        parts: list[str] = []
        current: Node | None = node
        while current is not None and current.type == "navigation_expression":
            suffix = _child(current, "navigation_suffix")
            name = _child(suffix, "simple_identifier")
            if suffix is None or name is None or _operator(suffix) != ".":
                return None
            parts.append(self.text(name))
            current = next(iter(_named(current)), None)
        if current is None or current.type != "simple_identifier":
            return None
        parts.append(self.text(current))
        parts.reverse()
        return parts

    # Walking declarations.

    def top_level(self, nodes: list[Node], scope: Scope) -> Steps[None]:
        """The file's declarations and, in a script, its statements."""
        yield from _nested(self.statements(nodes, scope))

    def walk_type(self, cls: KotlinType) -> Steps[None]:
        """
        Walks the declaration of `cls`: its header, the initial values of
        its properties, its initialisers and nested types; the bodies of its
        functions are deferred.
        """
        scope = cls.scope
        node = cls.node
        initializers = Scope(scope)
        if node is not None:
            self.type_parameters(node, scope)
            for specifier in _named(node):
                if specifier.type != "delegation_specifier":
                    continue
                yield from _nested(self.supertype(specifier, cls, initializers))
            for parameter in _named(_child(node, "primary_constructor")):
                if parameter.type != "class_parameter":
                    continue
                name = _child(parameter, "simple_identifier")
                type_node = next(
                    (c for c in _named(parameter) if c.type in TYPE_NODES), None
                )
                found = (
                    self.type_of(type_node, scope) if type_node is not None else None
                )
                default = next(
                    (
                        c
                        for c in _named(parameter)
                        if c not in (name, type_node)
                        and c.type != "binding_pattern_kind"
                    ),
                    None,
                )
                if default is not None:
                    yield from _nested(self.evaluate(default, Scope(scope)))
                # A `val` or `var` parameter is a property of the class, which
                # the members of an inner receiver hide; a plain one is a local.
                plain = _child(parameter, "binding_pattern_kind") is None
                if name is not None and plain:
                    initializers.bind(self.text(name), Value(found))
        for member in _named(cls.body):
            yield from _nested(self.member(member, cls, initializers))

    def supertype(self, specifier: Node, cls: KotlinType, scope: Scope) -> Steps[None]:
        """
        A supertype of a class: a type reference, and for a class whose
        constructor is called (`: SecureRandom()`) also a construction.
        """
        inner = next(iter(_named(specifier)), None)
        if inner is None:
            return
        if inner.type == "constructor_invocation":
            type_node = next((c for c in _named(inner) if c.type in TYPE_NODES), None)
            if type_node is None:
                return
            found = self.type_of(type_node, cls.scope)
            arguments = _child(inner, "value_arguments")
            site = None
            if isinstance(found, Symbol) and self.catalog.is_type(found):
                site = self.record(found, inner)
                self.construct(site)
            values = yield from _nested(self.walk_arguments(arguments, None, scope))
            if site is not None:
                self.arguments(site, values)
        elif inner.type == "explicit_delegation":
            for child in _named(inner):
                if child.type in TYPE_NODES:
                    self.type_of(child, cls.scope)
                else:
                    yield from _nested(self.evaluate(child, Scope(scope)))
        else:
            self.type_of(inner, cls.scope)

    def member(self, node: Node, cls: KotlinType, initializers: Scope) -> Steps[None]:
        """A member of the body of `cls`."""
        kind = node.type
        self.assigned = captured(node, self.text)
        if kind in TYPE_DECLARATIONS:
            name_node = _child(node, "type_identifier")
            simple = self.text(name_node) if name_node is not None else "Companion"
            nested = cls.types.get(simple)
            if nested is not None:
                yield from _nested(self.walk_type(nested))
        elif kind == "property_declaration":
            yield from _nested(self.property(node, initializers, cls))
        elif kind == "function_declaration":
            self.defer_function(node, cls.scope, cls)
        elif kind == "anonymous_initializer":
            yield from _nested(
                self.block(_named(_child(node, "statements")), Scope(initializers))
            )
        elif kind == "secondary_constructor":
            self.defer(partial(self.secondary_constructor, node, cls))
        elif kind == "enum_entry":
            for argument in _named(_child(node, "value_arguments")):
                yield from _nested(self.evaluate(argument, Scope(initializers)))
            body = _child(node, "class_body")
            if body is not None:
                yield from _nested(self.object_body(body, [cls], node, cls.scope))
        elif kind == "type_alias":
            self.alias(node, cls.scope, record=True)
        else:
            yield from _nested(self.statement(node, initializers))

    def defer(self, steps: Callable[[], Steps[None]]) -> None:
        """Walks `steps` after the code that sets up the file's names."""
        self.deferred.append(steps)

    def secondary_constructor(self, node: Node, cls: KotlinType) -> Steps[None]:
        """`constructor(…) : super(…) { … }`."""
        self.assigned = captured(node, self.text)
        scope = Scope(cls.scope)
        self.parameters(_child(node, "function_value_parameters"), scope)
        delegation = _child(node, "constructor_delegation_call")
        if delegation is not None:
            arguments = _child(delegation, "value_arguments")
            site = None
            superclass = cls.superclass or next(
                (b for b in cls.embedded if isinstance(b, Symbol)), None
            )
            if (
                _operator(delegation) == "super"
                and isinstance(superclass, Symbol)
                and self.catalog.is_type(superclass)
            ):
                site = self.record(superclass, delegation)
                self.construct(site)
            values = yield from _nested(self.walk_arguments(arguments, None, scope))
            if site is not None:
                self.arguments(site, values)
        body = _child(node, "block") or _child(node, "statements")
        if body is not None:
            yield from _nested(self.block(_named(body), Scope(scope)))

    def fixed_property(self, node: Node, value: Node | None) -> bool:
        return bool(
            value
            and value.type == "call_expression"
            and self.is_val(node)
            and not _child(node, "getter")
            and not _child(node, "property_delegate")
            and not (_modifiers(node) & {"open", "override", "abstract"})
        )

    def property(self, node: Node, scope: Scope, cls: KotlinType | None) -> Steps[None]:
        """
        A property, local or of a class or the file: its declared type, its
        initial value or delegate, walked now, and its accessors, deferred.
        """
        receiver_node = node.child_by_field_name("receiver")
        declaration = _child(node, "variable_declaration")
        several = _child(node, "multi_variable_declaration")
        declared: Type | None = None
        type_node = None
        if declaration is not None:
            type_node = next(
                (c for c in _named(declaration) if c.type in TYPE_NODES), None
            )
        inner = Scope(scope)
        self.declare_type_parameters(node, inner)
        receiver: Type | None = None
        if receiver_node is not None:
            receiver_type = next(iter(_named(receiver_node)), None)
            if receiver_type is not None:
                receiver = self.type_of(receiver_type, inner)
        if type_node is not None:
            declared = self.type_of(type_node, inner)
        value = next(
            (
                c
                for c in _named(node)
                if c not in (declaration, several, receiver_node, type_node)
                and c.type
                not in (
                    "binding_pattern_kind",
                    "getter",
                    "setter",
                    "type_parameters",
                    "type_constraints",
                    "property_delegate",
                )
            ),
            None,
        )
        found: Type | None = None
        if value is not None and _key(value) in self.walked:
            found = self.walked[_key(value)]
        elif value is not None:
            found = yield from _nested(self.evaluate(value, Scope(inner)))
        delegate = _child(node, "property_delegate")
        lazy: Type | None = None
        if delegate is not None:
            for child in _named(delegate):
                lazy = yield from _nested(self.evaluate(child, Scope(inner)))
                callee = next(iter(_named(child)), None)
                if not (
                    child.type == "call_expression"
                    and callee is not None
                    and self.text(callee) == "lazy"
                    and not self.shadowed("lazy", inner)
                ):
                    lazy = None
        for accessor in _named(node):
            if accessor.type in ("getter", "setter"):
                self.defer(partial(self.accessor, accessor, inner, receiver))
        if type_node is None:
            declared = _real(found) if delegate is None else lazy
        name = _child(declaration, "simple_identifier") if declaration else None
        if name is not None and receiver_node is None:
            if cls is None:
                text = self.text(name)
                known = None
                if scope.parent is None:
                    existing = scope.get(text)
                    known = existing.known if isinstance(existing, Value) else None
                    if self.fixed_property(node, value):
                        known = self.values.get(_key(value)) if value else None
                elif value is not None and (
                    self.is_val(node) or text not in self.assigned
                ):
                    known = self.known(value, inner)
                if scope.parent is not None:
                    scope.bind(DECLARED + text, Value(declared))
                scope.bind(text, Value(declared, known))
            else:
                if type_node is None:
                    cls.fields[self.text(name)] = declared
                if value and self.fixed_property(node, value):
                    site = self.values.get(_key(value))
                    if isinstance(site, SiteValue):
                        cls.constants[self.text(name)] = site
        if cls is None and several is not None:
            for item in _named(several):
                name = _child(item, "simple_identifier")
                if name is not None:
                    scope.bind(self.text(name), UNKNOWN)

    def accessor(self, node: Node, scope: Scope, receiver: Type | None) -> Steps[None]:
        """A getter or setter of a property."""
        self.assigned = captured(node, self.text)
        inner = Scope(scope)
        if receiver is not None:
            self.receivers[inner.identity] = Receiver(receiver)
        parameter = _child(node, "parameter_with_optional_type")
        if parameter is not None:
            name = _child(parameter, "simple_identifier")
            if name is not None:
                inner.bind(self.text(name), UNKNOWN)
        body = _child(node, "function_body")
        if body is not None:
            yield from _nested(self.function_body(body, Scope(inner)))

    def defer_function(
        self, node: Node, scope: Scope, cls: KotlinType | None = None
    ) -> None:
        """
        Defers the body of a function. The body of one whose result type is
        not declared but given by its expression body is walked first, so
        that calls of it have its result.
        """
        # A local function can run before or after subsequent outer writes.
        parent = scope
        if cls is None and self.changed:
            parent = Scope(scope)
            parent.hide_changes(self.changed)
        body = _child(node, "function_body")
        name = _child(node, "simple_identifier")
        inferred = (
            body is not None
            and name is not None
            and _child(body, "statements") is None
            and _operator(body) == "="
            and next((c for c in _named(node) if c.type in TYPE_NODES), None) is None
        )
        if not inferred or name is None:
            self.defer(partial(self.function, node, parent, None))
            return
        text = self.text(name)

        def result(found: Type | None) -> None:
            found = _real(found)
            extension = self.declared_extensions.get(_key(node))
            if extension is not None:
                extension.result = found
            elif cls is not None:
                method = cls.methods.get(text)
                if method and method.returns == (None,):
                    cls.methods[text] = dataclasses.replace(method, returns=(found,))
            else:
                binding = scope.get(text)
                if isinstance(binding, LocalFunction) and binding.returns == (None,):
                    scope.bind(text, dataclasses.replace(binding, returns=(found,)))

        self.inferred.append(partial(self.function, node, parent, result))

    def function(
        self,
        node: Node,
        parent: Scope,
        result: Callable[[Type | None], None] | None,
    ) -> Steps[None]:
        """
        A function: its types, parameters and body; `result` is given the
        type of an expression body.
        """
        self.assigned = captured(node, self.text)
        self.changed = assigned_in(node, self.text)
        scope = Scope(parent)
        self.declare_type_parameters(node, scope)
        self.bound_types(node, scope)
        self.type_parameters(node, scope)
        receiver_node = node.child_by_field_name("receiver")
        if receiver_node is not None:
            receiver_type = next(iter(_named(receiver_node)), None)
            found = None
            if receiver_type is not None:
                found = self.type_of(receiver_type, scope)
            name = _child(node, "simple_identifier")
            labels = frozenset({self.text(name)}) if name is not None else frozenset()
            self.receivers[scope.identity] = Receiver(found, labels)
        type_node = next((c for c in _named(node) if c.type in TYPE_NODES), None)
        if type_node is not None:
            self.type_of(type_node, scope)
        yield from _nested(
            self.parameters_with_defaults(
                _child(node, "function_value_parameters"), scope
            )
        )
        body = _child(node, "function_body")
        if body is not None:
            found = yield from _nested(self.function_body(body, Scope(scope)))
            if result is not None:
                result(found)
            if not _named(_child(node, "function_value_parameters")):
                self.returns(node, body)

    def returns(self, node: Node, body: Node) -> None:
        statements = _child(body, "statements")
        if not statements:
            parts = _named(body)
            if len(parts) == 1:
                self.links.returned(
                    node.start_byte, [self.values.get(_key(self.unwrap(parts[0])))]
                )
            return
        name = _child(node, "simple_identifier")
        if _completes(statements) or not name:
            return
        stack = [statements]
        values = []
        while stack:
            child = stack.pop()
            if child.type in ("function_declaration", "lambda_literal"):
                return
            if (
                child.type == "call_expression"
                and _named(child)
                and self.text(_named(child)[0]) == self.text(name)
            ):
                return
            if child.type == "jump_expression" and _operator(child) == "return":
                parts = _named(child)
                values.append(
                    self.values.get(_key(self.unwrap(parts[0])))
                    if len(parts) == 1
                    else None
                )
            stack.extend(child.named_children)
        self.links.returned(node.start_byte, values)

    def function_body(self, body: Node, scope: Scope) -> Steps[Type | None]:
        """A block body `{ … }` or an expression body `= …`."""
        statements = _child(body, "statements")
        if statements is not None or _operator(body) == "{":
            yield from _nested(self.block(_named(statements), scope))
            return None
        expression = next(iter(_named(body)), None)
        if expression is None:
            return None
        return (yield from _nested(self.evaluate(expression, scope)))

    def type_parameters(self, node: Node, scope: Scope) -> None:
        """Records the types in the bounds of type parameters."""
        for parameter in _named(_child(node, "type_parameters")):
            for bound in _named(parameter):
                if bound.type in TYPE_NODES:
                    self.type_of(bound, scope)
        for constraint in _named(_child(node, "type_constraints")):
            for bound in _named(constraint):
                if bound.type in TYPE_NODES:
                    self.type_of(bound, scope)

    def parameters(self, node: Node | None, scope: Scope) -> None:
        """Binds the parameters of a function, whose values are not known."""
        self.parameters_of([p for p in _named(node) if p.type == "parameter"], scope)

    def parameters_with_defaults(self, node: Node | None, scope: Scope) -> Steps[None]:
        """Binds the parameters of a function and walks their default values."""
        for child in _named(node):
            if child.type == "parameter":
                self.parameters_of([child], scope)
            else:
                # A default value.
                yield from _nested(self.evaluate(child, Scope(scope)))

    def parameters_of(self, nodes: list[Node], scope: Scope) -> None:
        """Binds the parameters `nodes` to values of their declared types."""
        for parameter in nodes:
            name = _child(parameter, "simple_identifier")
            type_node = next(
                (c for c in _named(parameter) if c.type in TYPE_NODES), None
            )
            found = self.type_of(type_node, scope) if type_node is not None else None
            if name is not None:
                scope.bind(self.text(name), Value(found))

    def object_body(
        self, body: Node, bases: list[Type], node: Node, scope: Scope
    ) -> Steps[KotlinType]:
        """Declares and walks an object expression or an enum entry's body."""
        cls = KotlinType(name="", scope=Scope(scope), is_object=True, body=body)
        self.receivers[cls.scope.identity] = Receiver(cls)
        cls.embedded.extend(bases)
        for member in _named(body):
            if member.type in TYPE_DECLARATIONS:
                nested = self.declare_type(member, cls.scope, cls.name)
                cls.types[nested.name.rpartition(".")[2]] = nested
        self.fill(cls)
        yield from _nested(self.walk_type(cls))
        return cls

    # Statements.

    def block(self, nodes: list[Node], scope: Scope) -> Steps[Type | None]:
        """
        Walks a block's statements in `scope`; returns the type of the last
        one if it is an expression. Local types and functions are known
        from the start of the block.
        """
        declared = self.declare(nodes, scope, "")
        for cls in declared:
            self.fill(cls)
        self.declare_functions(nodes, scope)
        self.prepare([], scope, declared)
        return (yield from _nested(self.statements(nodes, scope)))

    def statements(self, nodes: list[Node], scope: Scope) -> Steps[Type | None]:
        """Walks declared statements; returns the type of the last one."""
        found: Type | None = None
        for node in nodes:
            found = yield from _nested(self.statement(node, scope))
        return found

    def statement(self, node: Node, scope: Scope) -> Steps[Type | None]:
        kind = node.type
        if kind in SKIPPED:
            return None
        if kind in TYPE_DECLARATIONS:
            name_node = _child(node, "type_identifier")
            found = scope.get(TYPE + self.text(name_node)) if name_node else None
            if isinstance(found, KotlinType) and found.node == node:
                yield from _nested(self.walk_type(found))
            return None
        if kind == "property_declaration":
            yield from _nested(self.property(node, scope, None))
            return None
        if kind == "function_declaration":
            self.defer_function(node, scope)
            return None
        if kind == "type_alias":
            self.alias(node, scope, record=True)
            return None
        if kind in ("getter", "setter"):
            self.defer(partial(self.accessor, node, scope, None))
            return None
        found = yield from _nested(self.evaluate(node, scope))
        if kind == "as_expression":
            self.cast(scope, self.as_cast(node, scope))
        return found

    def statements_of(self, node: Node | None, scope: Scope) -> Steps[Type | None]:
        """A control structure body: a block `{ … }` or one statement."""
        if node is None:
            return None
        if node.type == "statements":
            return (yield from _nested(self.block(_named(node), scope.block())))
        children = _named(node)
        if len(children) == 1 and children[0].type == "statements":
            return (yield from _nested(self.block(_named(children[0]), scope.block())))
        if len(children) == 1:
            return (yield from _nested(self.statement(children[0], scope.block())))
        yield from _nested(self.block(children, scope.block()))
        return None

    # Expressions.

    def evaluate(self, node: Node, scope: Scope) -> Steps[Type | None]:
        """Walks the expression `node`, recording sites, and returns its type."""
        if node.type in (
            "while_statement",
            "do_while_statement",
            "for_statement",
            "when_expression",
            "try_expression",
        ):
            scope.invalidate(assigned_in(node, self.text))
            scope = scope.fork()
        elif node.type in ("prefix_expression", "postfix_expression") and _tokens(
            node
        ) in ("++", "--"):
            scope.invalidate(assigned_in(node, self.text))
        ref = yield from _nested(self.expression(node, scope))
        return ref.type if isinstance(ref, Value) else None

    def expression(self, node: Node, scope: Scope) -> Steps[Ref | None]:
        """What the expression `node` refers to, walked."""
        kind = node.type
        if kind in SKIPPED:
            return None
        if kind in (
            "simple_identifier",
            "navigation_expression",
            "this_expression",
            "callable_reference",
        ):
            return (yield from _nested(self.reference(node, scope)))
        if kind == "interpolated_identifier":
            return self.first_name(node, scope)
        if kind == "call_expression":
            return (yield from _nested(self.call(node, scope)))
        if kind == "parenthesized_expression":
            inner = _named(node)
            if len(inner) != 1:
                return None
            return Value((yield from _nested(self.evaluate(inner[0], scope))))
        if kind == "postfix_expression":
            inner = next(iter(_named(node)), None)
            if inner is None:
                return None
            found = yield from _nested(self.evaluate(inner, scope))
            return Value(found) if _operator(node) == "!!" else None
        if kind == "as_expression":
            children = _named(node)
            type_node = next((c for c in children if c.type in TYPE_NODES), None)
            for child in children:
                if child is not type_node:
                    yield from _nested(self.evaluate(child, scope))
            return Value(self.type_of(type_node, scope) if type_node else None)
        if kind == "assignment":
            yield from _nested(self.assignment(node, scope))
            return None
        if kind == "jump_expression":
            for child in _named(node):
                yield from _nested(self.evaluate(child, scope))
            return Value(NOTHING)
        if kind == "if_expression":
            return Value((yield from _nested(self.if_expression(node, scope))))
        if kind == "when_expression":
            return Value((yield from _nested(self.when_expression(node, scope))))
        if kind == "try_expression":
            return Value((yield from _nested(self.try_expression(node, scope))))
        if kind == "for_statement":
            yield from _nested(self.for_statement(node, scope))
            return None
        if kind == "elvis_expression":
            types: list[Type | None] = []
            for child in _named(node):
                types.append((yield from _nested(self.evaluate(child, scope))))
            return Value(_join(types))
        if kind in ("conjunction_expression", "disjunction_expression"):
            yield from _nested(self.condition(node, scope))
            return None
        if kind == "lambda_literal":
            yield from _nested(self.lambda_(node, scope))
            return None
        if kind == "annotated_lambda":
            for child in _named(node):
                yield from _nested(self.evaluate(child, scope))
            return None
        if kind == "object_literal":
            bases: list[Type] = []
            for specifier in _named(node):
                if specifier.type == "delegation_specifier":
                    found = yield from _nested(self.object_supertype(specifier, scope))
                    if found is not None:
                        bases.append(found)
            body = _child(node, "class_body")
            if body is None:
                return None
            cls = yield from _nested(self.object_body(body, bases, node, scope))
            return Value(cls)
        if kind in (
            "statements",
            "control_structure_body",
        ):
            yield from _nested(self.statements_of(node, scope))
            return None
        if kind in TYPE_NODES:
            self.type_of(node, scope)
            return None
        if kind in TYPE_DECLARATIONS or kind in (
            "property_declaration",
            "function_declaration",
            "type_alias",
        ):
            yield from _nested(self.statement(node, scope))
            return None
        for child in self.operands(node):
            if child.type in TYPE_NODES:
                self.type_of(child, scope)
            else:
                yield from _nested(self.evaluate(child, scope))
        return None

    def assignment(self, node: Node, scope: Scope) -> Steps[None]:
        """
        `x.p = v`, `p = v` (`p` a property of an implicit receiver), `x += v`:
        a Java setter that is called (`b.keySize = 256` calls
        `setKeySize`), or a catalog field that is written, is a site with
        the written value as argument 1 (for `=` only). `x = v` ends the
        smart casts of a local `x`: it has the type of `v` from then on, or
        its declared type if that of `v` is unknown.
        """
        children = _named(node)
        if len(children) != 2:
            for child in children:
                yield from _nested(self.evaluate(child, scope))
            return
        target, value = children
        parts = _named(target)
        site = yield from self.assignment_site(target, parts, scope)
        found = yield from _nested(self.evaluate(value, scope))
        simple = _tokens(node) == "="
        if site is not None:
            values = [self.known(value, scope)] if simple else []
            self.arguments(site, values, syntax=Syntax.WRITE)
        if not simple:
            scope.invalidate(assigned_in(node, self.text))
        elif len(parts) == 1 and parts[0].type == "simple_identifier":
            self.assign_local(self.text(parts[0]), value, found, scope)

    def assignment_site(
        self, target: Node, parts: list[Node], scope: Scope
    ) -> Steps[SiteValue | None]:
        """Resolve the destination before evaluating the right-hand side."""
        site = None
        if len(parts) == 2 and parts[1].type == "navigation_suffix":
            owner, suffix = parts
            name = _child(suffix, "simple_identifier")
            ref = yield from _nested(self.reference(owner, scope))
            if name is not None and isinstance(ref, Value):
                known = self.known(owner, scope)
                receiver = known if isinstance(known, SiteValue) else None
                site = self.written(ref.type, self.text(name), target, receiver)
        elif len(parts) == 1 and parts[0].type == "simple_identifier":
            site = self.written_name(parts[0], scope)
        else:
            for part in parts:
                yield from _nested(self.evaluate(part, scope))
        return site

    def assign_local(
        self, name: str, value: Node, found: Type | None, scope: Scope
    ) -> None:
        """Update a local's known value and smart cast after a plain assignment."""
        declared = scope.lookup(DECLARED + name)
        if isinstance(self.local(name, scope, Value), Value) and isinstance(
            declared, Value
        ):
            known = None if name in self.assigned else self.known(value, scope)
            scope.assign(name, known, inferred=_real(found) or declared.type)

    def written(
        self,
        owner: Type | None,
        name: str,
        node: Node,
        receiver: SiteValue | None,
    ) -> SiteValue | None:
        """Records the setter call or catalog field write of `name` on `owner`."""
        found = self.member_of(owner, name, method=False)
        if isinstance(found, Symbol) and self.catalog.declares(found):
            return self.record(found, node, receiver=receiver)
        setter = self.setter(owner, name)
        if setter is not None and self.catalog.declares(setter):
            return self.record(setter, node, receiver=receiver)
        return None

    def written_name(self, node: Node, scope: Scope) -> SiteValue | None:
        """`name = v`: a local, or a property of an implicit receiver."""
        name = self.text(node)
        current: Scope | None = scope
        while current is not None:
            if isinstance(current.get(name), Value):
                return None
            receiver = self.receiver_of(current)
            if receiver is not None:
                for owner in self.implicit_owners(receiver):
                    if self.member_of(owner, name, method=False) is not None:
                        return self.written(owner, name, node, receiver.value)
            current = current.parent
        return None

    def condition(self, node: Node, scope: Scope) -> Steps[None]:
        """
        A condition: in `a && b`, `b` sees the smart casts of `a` being
        true, in `a || b` those of `a` being false.
        """
        children = _named(node)
        if node.type not in ("conjunction_expression", "disjunction_expression"):
            yield from _nested(self.evaluate(node, scope))
            return
        if len(children) != 2:
            for child in children:
                yield from _nested(self.evaluate(child, scope))
            return
        left, right = children
        yield from _nested(self.condition(left, scope))
        when_true, when_false = self.introduced(left, scope)
        casts = when_true if node.type == "conjunction_expression" else when_false
        yield from _nested(self.condition(right, self.narrowed(scope, casts)))

    def introduced(
        self, node: Node | None, scope: Scope
    ) -> tuple[dict[str, Type], dict[str, Type]]:
        """
        The smart casts the condition `node` makes when it is true and when
        it is false: `x is T` casts the local `x` to `T`.
        """
        if node is None:
            return {}, {}
        kind = node.type
        children = _named(node)
        if kind == "parenthesized_expression" and len(children) == 1:
            return self.introduced(children[0], scope)
        if kind == "prefix_expression" and _operator(node) == "!" and children:
            when_true, when_false = self.introduced(children[-1], scope)
            return when_false, when_true
        if kind in ("conjunction_expression", "disjunction_expression"):
            if len(children) != 2:
                return {}, {}
            left = self.introduced(children[0], scope)
            right = self.introduced(children[1], scope)
            if kind == "conjunction_expression":
                return {**left[0], **right[0]}, {}
            return {}, {**left[1], **right[1]}
        if kind == "check_expression" and len(children) == 2:
            subject, type_node = children
            operator = "".join(c.type for c in node.children if not c.is_named)
            if subject.type != "simple_identifier" or type_node.type not in TYPE_NODES:
                return {}, {}
            if operator not in ("is", "!is"):
                return {}, {}
            if not isinstance(scope.lookup(self.text(subject)), Value):
                return {}, {}
            found = self.type_of(type_node, scope, record=False)
            if found is None:
                return {}, {}
            casts = {self.text(subject): found}
            return (casts, {}) if operator == "is" else ({}, casts)
        return {}, {}

    def as_cast(self, node: Node, scope: Scope) -> dict[str, Type]:
        """
        The smart cast a statement `x as T` makes for the code after it: a
        failed cast throws, so the local `x` is a `T` from then on.
        """
        children = _named(node)
        operator = "".join(c.type for c in node.children if not c.is_named)
        if len(children) != 2 or operator != "as":
            return {}
        subject, type_node = children
        if subject.type != "simple_identifier" or type_node.type not in TYPE_NODES:
            return {}
        if not isinstance(scope.lookup(self.text(subject)), Value):
            return {}
        found = self.type_of(type_node, scope, record=False)
        return {} if found is None else {self.text(subject): found}

    def narrowed(self, scope: Scope, casts: dict[str, Type]) -> Scope:
        """A scope inside `scope` where the locals `casts` names have new types."""
        inner = Scope(scope)
        self.cast(inner, casts)
        return inner

    def cast(self, scope: Scope, casts: dict[str, Type]) -> None:
        """Gives the locals `casts` names their new types in `scope`."""
        for name, found in casts.items():
            binding = scope.lookup(name)
            known = binding.known if isinstance(binding, Value) else None
            scope.bind(name, Value(found, known))

    def if_expression(self, node: Node, scope: Scope) -> Steps[Type | None]:
        """
        `if`: each branch sees the smart casts of its outcome of the
        condition, and the code after it those of the branch that is not
        left when the other never completes (`if (o !is Mac) return`).
        """
        condition = node.child_by_field_name("condition")
        consequence = node.child_by_field_name("consequence")
        alternative = node.child_by_field_name("alternative")
        if condition is not None:
            yield from _nested(self.condition(condition, scope))
        when_true, when_false = self.introduced(condition, scope)
        types: list[Type | None] = []
        ends = []
        for branch, casts in ((consequence, when_true), (alternative, when_false)):
            path = scope.fork()
            if branch:
                branch_scope = path.block()
                self.cast(branch_scope, casts)
                types.append(
                    (yield from _nested(self.statements_of(branch, branch_scope)))
                )
            if not branch or _completes(branch):
                ends.append(path)
        if ends:
            scope.join(ends)
        if consequence is not None and not _completes(consequence):
            self.cast(scope, when_false)
        elif alternative is not None and not _completes(alternative):
            self.cast(scope, when_true)
        return _join(types) if len(types) == 2 else None

    def when_expression(self, node: Node, scope: Scope) -> Steps[Type | None]:
        """
        `when`: an entry `is T ->` casts the subject (a local, or one that
        `when (val x = …)` declares) to `T` in its body; an entry without
        a subject casts as an `if` condition does.
        """
        inner = Scope(scope)
        subject_node = _child(node, "when_subject")
        subject: str | None = None
        if subject_node is not None:
            declaration = _child(subject_node, "variable_declaration")
            value = next(
                (c for c in _named(subject_node) if c is not declaration), None
            )
            found = None
            if value is not None:
                found = yield from _nested(self.evaluate(value, inner))
            if declaration is not None:
                name = _child(declaration, "simple_identifier")
                type_node = next(
                    (c for c in _named(declaration) if c.type in TYPE_NODES), None
                )
                if type_node is not None:
                    found = self.type_of(type_node, inner)
                if name is not None:
                    subject = self.text(name)
                    inner.bind(subject, Value(_real(found)))
            elif value is not None and value.type == "simple_identifier":
                subject = self.text(value)
        types: list[Type | None] = []
        otherwise = False
        for entry in _named(node):
            if entry.type != "when_entry":
                continue
            casts: dict[str, Type] = {}
            conditions = [c for c in _named(entry) if c.type == "when_condition"]
            otherwise = otherwise or not conditions
            for condition in conditions:
                for part in _named(condition):
                    if part.type == "type_test":
                        type_node = next(
                            (c for c in _named(part) if c.type in TYPE_NODES), None
                        )
                        if type_node is None:
                            continue
                        found = self.type_of(type_node, inner)
                        if (
                            subject is not None
                            and found is not None
                            and _operator(part) == "is"
                            and len(conditions) == 1
                            and isinstance(inner.lookup(subject), Value)
                        ):
                            casts[subject] = found
                    else:
                        yield from _nested(self.condition(part, inner))
                        if subject_node is None and len(conditions) == 1:
                            casts.update(self.introduced(part, inner)[0])
            body = _child(entry, "control_structure_body")
            branch = self.narrowed(inner, casts)
            types.append((yield from _nested(self.statements_of(body, branch))))
        return _join(types) if otherwise else None

    def try_expression(self, node: Node, scope: Scope) -> Steps[Type | None]:
        """`try`: the types of the `try` block and of each `catch` block, joined."""
        types: list[Type | None] = []
        for child in _named(node):
            if child.type == "statements":
                types.append(
                    (yield from _nested(self.statements_of(child, scope.fork())))
                )
            elif child.type == "catch_block":
                inner = Scope(scope)
                name = _child(child, "simple_identifier")
                type_node = next(
                    (c for c in _named(child) if c.type in TYPE_NODES), None
                )
                found = (
                    self.type_of(type_node, inner) if type_node is not None else None
                )
                if name is not None:
                    inner.bind(self.text(name), Value(found))
                statements = _child(child, "statements")
                types.append(
                    (yield from _nested(self.statements_of(statements, inner)))
                    if statements is not None
                    else None
                )
            elif child.type == "finally_block":
                statements = _child(child, "statements")
                if statements is not None:
                    yield from _nested(self.statements_of(statements, scope))
        return _join(types)

    def for_statement(self, node: Node, scope: Scope) -> Steps[None]:
        """
        `for (x in xs) …`: the iterable is walked in `scope`, and the loop
        variables are bound in the body's scope with their declared types.
        An untyped loop variable is unknown: element types are not tracked.
        """
        inner = Scope(scope)
        body = None
        for child in _named(node):
            if child.type == "variable_declaration":
                self.loop_variable(child, inner)
            elif child.type == "multi_variable_declaration":
                for item in _named(child):
                    self.loop_variable(item, inner)
            elif child.type == "control_structure_body":
                body = child
            else:
                yield from _nested(self.evaluate(child, scope))
        yield from _nested(self.statements_of(body, inner))

    def loop_variable(self, node: Node, scope: Scope) -> None:
        """Binds the loop variable `node` (`x` or `x: T`) in `scope`."""
        name = _child(node, "simple_identifier")
        type_node = next((c for c in _named(node) if c.type in TYPE_NODES), None)
        found = self.type_of(type_node, scope) if type_node is not None else None
        if name is not None:
            scope.bind(self.text(name), Value(found))

    def is_val(self, node: Node) -> bool:
        """Whether the property declaration `node` is a `val`."""
        kind = _child(node, "binding_pattern_kind")
        return kind is not None and self.text(kind) == "val"

    def known(self, node: Node, scope: Scope) -> Argument | None:
        """
        The value of the expression `node`, already walked, if it is known:
        a literal, a template or strings joined with `+` from known parts,
        a site's value, or a constant or local with a known value.
        """
        node = self.unwrap(node)
        if (
            node.type in ("multiplicative_expression", "additive_expression")
            and _tokens(node) != "+"
            and node.end_byte - node.start_byte < 512
        ):
            children = _named(node)
            if len(children) == 2:
                return arithmetic(
                    self.known(children[0], scope),
                    _tokens(node),
                    self.known(children[1], scope),
                    2147483647,
                )
        if node.type == "if_expression" and node.end_byte - node.start_byte < 512:
            branches = [
                _named(node.child_by_field_name(field))
                for field in ("consequence", "alternative")
            ]
            if all(
                len(items) == 1 and items[0].type != "statements" for items in branches
            ):
                a, b = (self.known(items[0], scope) for items in branches)
                return a if a == b else None
        operands = self.concatenation(node)
        if operands is not None:
            return _joined([self.joined_value(self.known(o, scope)) for o in operands])
        node = self.unwrap(node)
        found = self.values.get(_key(node))
        if found is not None:
            return found
        if node.type == "string_literal":
            return self.string_literal(node, lambda n: self.joined_part(n, scope))
        return self.number(node)

    def joined_part(self, node: Node, scope: Scope) -> Literal | None:
        """The value of an interpolated part of a template, walked."""
        if node.type == "interpolated_expression":
            inner = next(iter(_named(node)), None)
            return None if inner is None else self.joined_part(inner, scope)
        return self.joined_value(self.known(node, scope))

    def joined_value(self, value: Argument | None) -> Literal | None:
        """
        The value of a part of joined strings: a literal, or the catalog
        value of a library constant that the part reads.
        """
        if isinstance(value, Literal):
            return value
        if isinstance(value, SiteValue):
            found = self.catalog.value(self.sites[value.site].target)
            return None if found is None else Literal(found)
        return None

    def string_literal(
        self, node: Node, part: Callable[[Node], Literal | None]
    ) -> Literal | None:
        """
        The value of a string literal: known when each interpolated part
        (`$name`, `${expression}`) is, by `part`.
        """
        raw = self.text(node).startswith('"""')
        pieces: list[str] = []
        for child in node.named_children:
            if child.type == "string_content":
                text = self.text(child)
                piece = text if raw else unescaped(text)
            elif child.type in ("interpolated_identifier", "interpolated_expression"):
                value = part(child)
                piece = None if value is None else str(value.value)
            else:
                continue
            if piece is None:
                return None
            pieces.append(piece)
        value = "".join(pieces)
        return Literal(value) if len(value) <= MAX_LITERAL else None

    def number(self, node: Node) -> Literal | None:
        """The value of an integer literal (also with `L`)."""
        if node.type == "long_literal":
            node = next(iter(node.named_children), node)
        if node.type in INTEGERS:
            value = integer_value(self.text(node))
            return None if value is None else Literal(value)
        return None

    def concatenation(self, node: Node) -> list[Node] | None:
        """
        The operands of a `+` chain, or None if `node` is not one. `+` groups
        from the left, so brackets around a left operand change nothing, but
        a bracketed right operand is one operand: in `"AES_" + (BITS + 8)`
        the numbers are added, not joined.
        """
        current = self.unwrap(node)
        if current.type != "additive_expression" or _tokens(current) != "+":
            return None
        found: list[Node] = []
        while current.type == "additive_expression" and _tokens(current) == "+":
            children = _named(current)
            if len(children) != 2:
                return None
            left, right = children
            found.append(right)
            current = self.unwrap(left)
        found.append(current)
        found.reverse()
        return found

    def unwrap(self, node: Node) -> Node:
        """`node` without parentheses, casts and `!!`, which keep its value."""
        while True:
            children = _named(node)
            if node.type == "parenthesized_expression" and len(children) == 1:
                node = children[0]
            elif node.type == "as_expression" and children:
                node = children[0]
            elif node.type == "postfix_expression" and _operator(node) == "!!":
                node = children[0]
            else:
                return node

    def operands(self, node: Node) -> list[Node]:
        """
        The parts of an expression to walk; the operands of a chain of the
        same binary operator (`a + b + c`), left to right.
        """
        found: list[Node] = []
        stack = [node]
        while stack:
            current = stack.pop()
            if current is node or (
                current.type == node.type
                and node.type.endswith("_expression")
                and len(_named(current)) == 2
            ):
                stack.extend(reversed(_named(current)))
            else:
                found.append(current)
        return found

    def object_supertype(self, specifier: Node, scope: Scope) -> Steps[Type | None]:
        """A supertype of an object expression: each catalog type is constructed."""
        inner = next(iter(_named(specifier)), None)
        if inner is None:
            return None
        type_node = inner
        arguments = None
        if inner.type == "constructor_invocation":
            type_node = next((c for c in _named(inner) if c.type in TYPE_NODES), inner)
            arguments = _child(inner, "value_arguments")
        elif inner.type == "explicit_delegation":
            for child in _named(inner):
                if child.type not in TYPE_NODES:
                    yield from _nested(self.evaluate(child, Scope(scope)))
            type_node = next((c for c in _named(inner) if c.type in TYPE_NODES), inner)
        found = self.type_of(type_node, scope)
        site = self.values.get(_key(type_node))
        values = yield from _nested(self.walk_arguments(arguments, None, scope))
        if isinstance(site, SiteValue):
            self.construct(site)
            self.arguments(site, values)
        return found

    def lambda_(
        self,
        node: Node,
        scope: Scope,
        it: Value | None = None,
        receiver: Receiver | None = None,
    ) -> Steps[Type | None]:
        """
        A lambda: typed parameters have their types, others none, except
        that `it`, or a single parameter, is the value `it` if given.
        `receiver` is the implicit receiver of a lambda with a receiver.
        Returns the type of its last expression.
        """
        inner = Scope(scope)
        inner.hide_changes(self.changed)
        if receiver is not None:
            self.receivers[inner.identity] = receiver
        parameters = _child(node, "lambda_parameters")
        if parameters is None:
            inner.bind("it", it or UNKNOWN)
        items = _named(parameters)
        if (
            it is not None
            and len(items) == 1
            and items[0].type == "variable_declaration"
        ):
            name = _child(items[0], "simple_identifier")
            if name is not None and not any(
                c.type in TYPE_NODES for c in _named(items[0])
            ):
                inner.bind(self.text(name), it)
                items = []
        for parameter in items:
            if parameter.type == "variable_declaration":
                name = _child(parameter, "simple_identifier")
                type_node = next(
                    (c for c in _named(parameter) if c.type in TYPE_NODES), None
                )
                found = None
                if type_node is not None:
                    found = self.type_of(type_node, inner)
                if name is not None:
                    inner.bind(self.text(name), Value(found))
            else:
                for item in _named(parameter):
                    name = _child(item, "simple_identifier")
                    type_node = next(
                        (c for c in _named(item) if c.type in TYPE_NODES), None
                    )
                    if type_node is not None:
                        self.type_of(type_node, inner)
                    if name is not None:
                        inner.bind(self.text(name), UNKNOWN)
        return (
            yield from _nested(self.block(_named(_child(node, "statements")), inner))
        )

    # Names and members.

    def reference(self, node: Node, scope: Scope) -> Steps[Ref | None]:
        """
        What a name or a chain of members (`a.b.c`) refers to: a value, a
        type or a package. Catalog fields and getters along the chain are
        recorded as they are passed.
        """
        chain: list[Node] = []
        current = node
        while current.type == "navigation_expression":
            chain.append(current)
            owner = next(iter(_named(current)), None)
            if owner is None:
                return None
            current = owner
        ref: Ref | None
        if current.type == "simple_identifier":
            ref = self.first_name(current, scope)
        elif current.type == "this_expression":
            ref = self.this(current, scope)
        elif current.type == "callable_reference":
            ref = yield from _nested(self.callable_reference(current, scope))
        elif current.type == "super_expression":
            ref = self.super_(current, scope)
        else:
            ref = yield from _nested(self.expression(current, scope))
        previous = current
        for access in reversed(chain):
            owner_node = previous
            previous = access
            suffix = _child(access, "navigation_suffix")
            if suffix is None:
                return None
            name = _child(suffix, "simple_identifier")
            if _operator(suffix) == "::":
                if name is None:
                    ref = self.class_literal(ref, owner_node)
                    continue
                target = self.method_of(ref, self.text(name), scope)
                if isinstance(target, Symbol) and self.catalog.declares(target):
                    self.record(target, access)
                ref = None
                continue
            if name is None:
                return None
            if isinstance(ref, ClassLiteral):
                # `X::class.java`: the `Class` object of `X`.
                if self.text(name) == "java" and ref.site is not None:
                    self.values[_key(access)] = ref.site
                ref = None
                continue
            ref = self.member_ref(ref, self.text(name), access, owner_node, scope)
        return ref

    def callable_reference(self, node: Node, scope: Scope) -> Steps[Ref | None]:
        """
        `X::class`, a class literal; `Type::m` and `x::m`, which name a
        member; `::T`, which names a constructor.
        """
        name = _child(node, "simple_identifier")
        owner = _child(node, "type_identifier")
        if name is None:
            if owner is None:
                return None
            found = self.simple_type(self.text(owner), scope)
            return self.class_literal(TypeName(found), owner)
        if owner is None:
            target, _ = self.function_named(name, scope)
            if isinstance(target, TypeName) and isinstance(target.type, Symbol):
                if self.catalog.is_type(target.type):
                    self.construct(self.record(target.type, node))
            return None
        ref = self.first_name(owner, scope)
        member = self.method_of(ref, self.text(name), scope)
        if isinstance(member, Symbol) and self.catalog.declares(member):
            self.record(member, node)
        return None
        yield

    def super_(self, node: Node, scope: Scope) -> Super | None:
        """`super`, `super<T>` or `super@Outer`: the bases of the enclosing class."""
        type_node = next((c for c in _named(node) if c.type in TYPE_NODES), None)
        if type_node is not None:
            found = self.type_of(type_node, scope, record=False)
            return Super((found,)) if found is not None else None
        label = _child(node, "type_identifier")
        current: Scope | None = scope
        while current is not None:
            receiver = self.receiver_of(current)
            cls = receiver.type if receiver is not None else None
            if (
                receiver is not None
                and isinstance(cls, KotlinType)
                and cls.scope is current
                and (label is None or self.text(label) in receiver.labels)
            ):
                return Super(tuple(cls.embedded))
            current = current.parent
        return None

    def class_literal(self, ref: Ref | None, node: Node) -> ClassLiteral | None:
        """`X::class` where `X`, at `node`, refers to `ref`: a type reference."""
        if not isinstance(ref, TypeName):
            return None
        found = ref.type
        site = None
        if isinstance(found, Symbol) and self.catalog.is_type(found):
            site = self.record(found, node)
        return ClassLiteral(site)

    def this(self, node: Node, scope: Scope) -> Ref | None:
        """`this`, or `this@label`: the innermost implicit receiver (so labelled)."""
        label = _child(node, "type_identifier")
        wanted = self.text(label) if label is not None else None
        current: Scope | None = scope
        while current is not None:
            receiver = self.receiver_of(current)
            if receiver is not None and (wanted is None or wanted in receiver.labels):
                return Value(receiver.type, receiver.value)
            current = current.parent
        return None

    def first_name(self, node: Node, scope: Scope) -> Ref:
        """
        A simple name in an expression: a local, a member of an implicit
        receiver, a type or property of the file, an imported name, or else
        a package. An explicit import wins over the file's own top-level
        declarations, as in `declared_type`.
        """
        name = self.text(node)
        binding = self.local(name, scope, Value)
        current: Scope | None = scope
        while current is not None:
            if current.parent is None and not self.names.imports(name):
                binding = binding or current.get(name)
            if isinstance(binding, Value):
                if binding.known is not None:
                    self.values[_key(node)] = binding.known
                return binding
            receiver = self.receiver_of(current)
            if receiver is not None:
                for owner in self.implicit_owners(receiver):
                    found = self.member_of(owner, name, method=False)
                    if isinstance(found, (Symbol, Getter, Value)):
                        return self.read(found, node, receiver.value)
            binding = self.declared_type(name, current)
            if binding is not None:
                return TypeName(binding)
            current = current.parent
        imported = self.names.lookup(name)
        if imported is not None:
            if self.catalog.is_type(imported):
                return TypeName(imported)
            return self.field_read(imported, node)
        return Package(name)

    def declared_type(self, name: str, scope: Scope) -> LocalType | Symbol | None:
        """
        The type or type alias `name` that `scope` itself declares. An
        explicit import wins over the file's own top-level declarations,
        which Kotlin looks up with the rest of the file's package.
        """
        if scope.parent is None and self.names.imports(name):
            return None
        binding = scope.get(TYPE + name)
        return binding if isinstance(binding, (LocalType, Symbol)) else None

    def local(
        self, name: str, scope: Scope, kinds: type | tuple[type, ...]
    ) -> Binding | None:
        """
        The local binding of `name` of one of `kinds` in `scope` or an
        enclosing function, lambda or block, if any. A local wins over the
        members of every implicit receiver; the file's own bindings do not.
        """
        current: Scope | None = scope
        while current is not None and current.parent is not None:
            binding = current.get(name)
            if isinstance(binding, kinds):
                return binding
            current = current.parent
        return None

    def implicit_owners(self, receiver: Receiver) -> list[Type]:
        """
        The types whose members code sees through an implicit receiver: its
        type, and a class's companion object.
        """
        owners: list[Type] = []
        if receiver.type is not None:
            owners.append(receiver.type)
        if isinstance(receiver.type, KotlinType) and receiver.type.companion:
            owners.append(receiver.type.companion)
        return owners

    def read(
        self, found: Symbol | Getter | Value, node: Node, receiver: SiteValue | None
    ) -> Ref:
        """
        A member read at `node` (`owner.name`, or a name alone): a catalog
        type, field or getter, recorded, or a property of the file.
        """
        if isinstance(found, Symbol):
            if self.catalog.is_type(found):
                return TypeName(found)
            return self.field_read(found, node)
        if isinstance(found, Getter):
            site = None
            if self.catalog.declares(found.symbol):
                site = self.record(found.symbol, node, receiver=receiver)
                self.arguments(site, [])
            results = self.catalog.returns(found.symbol, [])
            return Value(results[0] if results else None, site)
        if found.known is not None:
            self.values[_key(node)] = found.known
        return found

    def field_read(self, symbol: Symbol, node: Node) -> Value:
        """Records a read of the catalog field or constant `symbol`."""
        if self.catalog.declares(symbol):
            self.record(symbol, node)
        return Value(self.catalog.field_type(symbol))

    def member_ref(
        self,
        ref: Ref | None,
        name: str,
        node: Node,
        owner: Node,
        scope: Scope,
    ) -> Ref | None:
        """`x.name` at `node`, where `x`, at `owner`, refers to `ref`."""
        if isinstance(ref, Package):
            symbol = Symbol(name, frozenset({ref.name}))
            if self.catalog.is_type(symbol):
                return TypeName(symbol)
            return Package(f"{ref.name}.{name}")
        if isinstance(ref, TypeName):
            nested = self.nested_type(ref.type, name)
            if nested is not None:
                return TypeName(nested)
            for static in self.static_owners(ref.type):
                found = self.member_of(static, name, method=False, instance=False)
                if isinstance(found, (Symbol, Getter, Value)):
                    return self.read(found, node, None)
            return None
        if isinstance(ref, Super):
            for base in ref.types:
                found = self.member_of(base, name, method=False)
                if isinstance(found, (Symbol, Getter, Value)):
                    return self.read(found, node, None)
            return None
        if isinstance(ref, Value):
            found = self.member_of(ref.type, name, method=False)
            if isinstance(found, (Symbol, Getter, Value)):
                known = self.known(owner, scope)
                receiver = known if isinstance(known, SiteValue) else None
                return self.read(found, node, receiver)
        return None

    def static_owners(self, owner: Type | None) -> list[Type]:
        """
        Where `T.name` finds `name`: a catalog type's static members, an
        object's members, or a class's companion object's.
        """
        if isinstance(owner, Symbol):
            return [owner]
        if isinstance(owner, KotlinType):
            if owner.is_object:
                return [owner]
            if owner.companion is not None:
                return [owner.companion]
        return []

    def nested_type(self, owner: Type | None, name: str) -> Type | None:
        """The type `name` nested in `owner`, if it is one."""
        if isinstance(owner, KotlinType):
            return owner.types.get(name)
        if isinstance(owner, Symbol):
            member = find_member(self.catalog, owner, name, SEPARATOR)
            if member is not None and self.catalog.is_type(member):
                return member
        return None

    def member_of(
        self, owner: Type | None, name: str, method: bool, instance: bool = True
    ) -> Symbol | Getter | LocalFunction | Value | None:
        """
        The member `name` of a value of type `owner`: a catalog member (also
        inherited), or a function (with `method`) or property of a type of
        the file, searching its bases breadth-first. A property of an
        instance (`instance`) of a catalog type may be a Java getter.
        """
        queue: list[Type | None] = [owner]
        seen: set[int] = set()
        while queue:
            current = queue.pop(0)
            if isinstance(current, Symbol):
                found = find_member(self.catalog, current, name, SEPARATOR)
                if found is not None and not (
                    not method and instance and self.is_getter(found, name)
                ):
                    return found
                if not method and instance:
                    getter = self.getter(current, name)
                    if getter is not None:
                        return Getter(getter)
                continue
            if current is None or id(current) in seen:
                continue
            seen.add(id(current))
            if method and name in current.methods:
                return current.methods[name]
            if not method and name in current.fields:
                known = None
                if isinstance(current, KotlinType):
                    known = current.constants.get(name)
                return Value(current.fields[name], known)
            queue.extend(current.embedded)
        return None

    def getter(self, owner: Symbol, name: str) -> Symbol | None:
        """
        The Java getter of the catalog type `owner` (or its bases) that
        Kotlin shows as the property `name`, if exactly one is.
        """
        found = [
            member
            for getter in getter_names(name)
            if (member := find_member(self.catalog, owner, getter, SEPARATOR))
        ]
        return found[0] if len(found) == 1 else None

    def is_getter(self, member: Symbol, name: str) -> bool:
        """
        Whether the member `member`, found as `name`, is a getter whose
        property has its name (`isStrict`), not a field.
        """
        return getter_names(name) == [name] and self.catalog.field_type(member) is None

    def setter(self, owner: Type | None, name: str) -> Symbol | None:
        """
        The Java setter that `x.name = v` calls on a value of type `owner`:
        Kotlin has one only where the getter exists too.
        """
        queue: list[Type | None] = [owner]
        seen: set[int] = set()
        while queue:
            current = queue.pop(0)
            if isinstance(current, Symbol):
                found = find_member(self.catalog, current, name, SEPARATOR)
                if found is not None and not self.is_getter(found, name):
                    return None
                getter = self.getter(current, name)
                if getter is None:
                    continue
                method = setter_name(getter.name.rpartition(SEPARATOR)[2])
                return find_member(self.catalog, current, method, SEPARATOR)
            if current is None or id(current) in seen:
                continue
            seen.add(id(current))
            if name in current.fields:
                return None
            queue.extend(current.embedded)
        return None

    # Calls.

    def call(self, node: Node, scope: Scope) -> Steps[Ref | None]:
        """A call; returns its result."""
        children = _named(node)
        if not children:
            return None
        callee = children[0]
        suffix = _child(node, "call_suffix")
        target: Symbol | LocalFunction | TypeName | Extension | None = None
        receiver: SiteValue | None = None
        owner = None
        start, end = callee, callee
        if callee.type == "simple_identifier":
            target, receiver = self.function_named(callee, scope)
            name = self.text(callee)
            if (
                target is None
                and name in UNQUALIFIED_SCOPE_FUNCTIONS
                and not self.shadowed(name, scope)
            ):
                return Value(
                    (yield from _nested(self.scope_function(name, None, suffix, scope)))
                )
        elif callee.type == "navigation_expression":
            owner = next(iter(_named(callee)), None)
            navigation = _child(callee, "navigation_suffix")
            name_node = _child(navigation, "simple_identifier")
            if (
                owner is None
                or navigation is None
                or name_node is None
                or _operator(navigation) == "::"
            ):
                yield from _nested(self.evaluate(callee, scope))
            else:
                name = self.text(name_node)
                ref = yield from _nested(self.reference(owner, scope))
                target = self.method_of(ref, name, scope)
                if isinstance(ref, Value):
                    known = self.known(owner, scope)
                    if target is None and name in SCOPE_FUNCTIONS:
                        if not self.shadowed(name, scope):
                            value = Value(ref.type, known)
                            found = yield from _nested(
                                self.scope_function(name, value, suffix, scope)
                            )
                            if name in SELF_RESULTS and known is not None:
                                # `x.apply { … }` is `x`.
                                self.values[_key(node)] = known
                            return Value(found)
                    if isinstance(target, Symbol) and isinstance(known, SiteValue):
                        receiver = known
                start, end = owner, name_node
        else:
            yield from _nested(self.evaluate(callee, scope))
        site = None
        symbol: Symbol | None = None
        result: Type | None = None
        if isinstance(target, TypeName):
            if isinstance(target.type, Symbol) and self.catalog.is_type(target.type):
                symbol = target.type
                site = self.record(symbol, callee, key=node)
                self.construct(site)
            result = target.type
        elif isinstance(target, Symbol) and self.catalog.declares(target):
            symbol = target
            site = self.record(target, start, end, receiver, key=node)
            if owner and not receiver:
                self.links.receiver(site, _key(self.unwrap(owner)))
        values: list[Argument | None] = []
        if suffix is not None:
            for child in _named(suffix):
                if child.type == "type_arguments":
                    self.type_of(child, scope)
            values = yield from _nested(self.walk_arguments(suffix, symbol, scope))
        if site is not None:
            self.arguments(site, list(values))
        if isinstance(target, Symbol) and not self.catalog.is_type(target):
            results = self.catalog.returns(target, [self.hint(v) for v in values])
            result = results[0] if results else None
        elif isinstance(target, LocalFunction):
            if target.declaration is not None and not values:
                self.links.calls[_key(node)] = target.declaration
            result = target.returns[0] if target.returns else None
        elif isinstance(target, Extension):
            result = target.result
        return Value(result)

    def scope_function(
        self, name: str, owner: Value | None, suffix: Node | None, scope: Scope
    ) -> Steps[Type | None]:
        """
        A standard library scope function (`x.let { … }`, `with(x) { … }`,
        `lazy { … }`): its lambda sees `x` as `it` or as `this`, and its
        result is the lambda's or `x`.
        """
        arguments: list[Node] = []
        for child in _named(suffix):
            if child.type == "value_arguments":
                arguments.extend(_named(child))
            elif child.type == "annotated_lambda":
                arguments.append(child)
        lambda_node: Node | None = None
        label: str | None = None
        for argument in arguments:
            inner = argument
            if inner.type == "value_argument":
                inner = next(iter(_named(argument)), argument)
            if inner.type in ("annotated_lambda", "prefix_expression"):
                found_label = _child(inner, "label")
                literal = _child(inner, "lambda_literal")
                if literal is not None:
                    lambda_node, inner = literal, literal
                    if found_label is not None:
                        label = self.text(found_label).rstrip("@")
                    continue
            if inner.type == "lambda_literal":
                lambda_node = inner
                continue
            value = yield from _nested(self.evaluate(inner, Scope(scope)))
            if name == "with" and owner is None:
                owner = Value(value, self.known(inner, scope))
        if lambda_node is None:
            return None
        it: Value | None = None
        receiver: Receiver | None = None
        if owner is not None and name in IT_FUNCTIONS:
            it = Value(owner.type, owner.known)
        elif owner is not None and name in THIS_FUNCTIONS:
            labels = {name} if label is None else {label}
            value = owner.known if isinstance(owner.known, SiteValue) else None
            receiver = Receiver(owner.type, frozenset(labels), value)
        found = yield from _nested(self.lambda_(lambda_node, scope, it, receiver))
        if name in SELF_RESULTS:
            return owner.type if owner is not None else None
        return _real(found)

    def function_named(
        self, node: Node, scope: Scope
    ) -> tuple[Symbol | LocalFunction | TypeName | None, SiteValue | None]:
        """
        What `name(…)` calls, and the value of its implicit receiver if it
        is a site's: a local function, a function of an implicit receiver,
        a type of the file (its constructor), or an imported function or
        type. An explicit import wins over the file's own top-level
        functions, as in `declared_type`.
        """
        name = self.text(node)
        binding = self.local(name, scope, (LocalFunction, Value))
        current: Scope | None = scope
        while current is not None:
            if current.parent is None and not self.names.imports(name):
                binding = binding or current.get(name)
            if isinstance(binding, LocalFunction):
                return binding, None
            if isinstance(binding, Value):
                # A value of a function type, or with `invoke`.
                return None, None
            receiver = self.receiver_of(current)
            if receiver is not None:
                for owner in self.implicit_owners(receiver):
                    found = self.member_of(owner, name, method=True)
                    if isinstance(found, Symbol):
                        return found, receiver.value
                    if isinstance(found, LocalFunction):
                        return found, None
            binding = current.get(TYPE + name)
            if isinstance(binding, (LocalType, Symbol)):
                return TypeName(binding), None
            current = current.parent
        imported = self.names.lookup(name)
        if imported is not None and self.catalog.is_type(imported):
            return TypeName(imported), None
        return imported, None

    def method_of(
        self, ref: Ref | None, name: str, scope: Scope
    ) -> Symbol | LocalFunction | TypeName | Extension | None:
        """
        What `x.name(…)` calls, where `x` refers to `ref`: a member, which
        wins over an extension function of the file.
        """
        if isinstance(ref, Package):
            symbol = Symbol(name, frozenset({ref.name}))
            if self.catalog.is_type(symbol):
                return TypeName(symbol)
            return None
        if isinstance(ref, TypeName):
            nested = self.nested_type(ref.type, name)
            if nested is not None:
                return TypeName(nested)
            for owner in self.static_owners(ref.type):
                found = self.member_of(owner, name, method=True)
                if isinstance(found, (Symbol, LocalFunction)):
                    return found
            return None
        if isinstance(ref, Super):
            for owner in ref.types:
                found = self.member_of(owner, name, method=True)
                if isinstance(found, (Symbol, LocalFunction)):
                    return found
            return None
        if isinstance(ref, Value):
            found = self.member_of(ref.type, name, method=True)
            if isinstance(found, (Symbol, LocalFunction)):
                return found
            return self.extension(ref.type, name, scope)
        return None

    def walk_arguments(
        self, node: Node | None, callee: Symbol | None, scope: Scope
    ) -> Steps[list[Argument | None]]:
        """
        Walks the arguments of a call (a call suffix or value arguments) and
        returns their known values by position. A named argument takes the
        position of the callee's parameter of that name; without catalog
        `parameters` its value is not captured. Nothing is captured from a
        spread (`*a`) on, and a trailing lambda has no value. The values
        passed to a variable-length parameter become one list at its
        position.
        """
        values: list[Argument | None] = []
        if node is None:
            return values
        arguments: list[Node] = []
        for child in _named(node):
            if child.type == "value_arguments":
                arguments.extend(_named(child))
            elif child.type in ("value_argument", "annotated_lambda", "lambda_literal"):
                arguments.append(child)
        parameters = self.catalog.parameters(callee) if callee is not None else ()
        spread: int | None = None
        for written, argument in enumerate(arguments, 1):
            children = _named(argument)
            value = children[-1] if children else None
            label = None
            if (
                argument.type == "value_argument"
                and len(children) == 2
                and children[0].type == "simple_identifier"
                and "=" in _tokens(argument)
            ):
                label = self.text(children[0])
            values += [None] * (written - len(values))
            if value is None:
                continue
            if value.type == "spread_expression":
                spread = written if spread is None else spread
                for child in _named(value):
                    yield from _nested(self.evaluate(child, Scope(scope)))
                continue
            yield from _nested(self.evaluate(value, Scope(scope)))
            if argument.type != "value_argument" or spread is not None:
                continue
            position = written
            if label is not None:
                if label not in parameters:
                    continue
                position = parameters.index(label) + 1
            values += [None] * (position - len(values))
            if values[position - 1] is None:
                values[position - 1] = self.known(value, scope)
        varargs = self.catalog.varargs(callee) if callee is not None else None
        if varargs is None:
            return values
        if spread is not None and spread >= varargs:
            return values[: varargs - 1]
        if len(values) == varargs and values[-1] is not None:
            return [*values[:-1], ArrayValue((values[-1],))]
        if len(values) > varargs:
            return [*values[: varargs - 1], ArrayValue(tuple(values[varargs - 1 :]))]
        return values

    # Types.

    def simple_type(self, name: str, scope: Scope) -> Type | None:
        """
        The type a simple name names: a type parameter, alias or type of
        the file (innermost first), a type nested in a catalog base of an
        enclosing class, else what the imports say (see `declared_type`).
        """
        current: Scope | None = scope
        while current is not None:
            binding = self.declared_type(name, current)
            if binding is not None:
                return binding
            receiver = self.receiver_of(current)
            if receiver is not None and isinstance(receiver.type, KotlinType):
                for base in receiver.type.embedded:
                    nested = self.nested_type(base, name)
                    if nested is not None:
                        return nested
            current = current.parent
        found = self.names.lookup(name)
        if found is not None and self.catalog.is_type(found):
            return found
        return None

    def type_of(self, node: Node, scope: Scope, record: bool = True) -> Type | None:
        """
        The type that the type `node` names, type arguments left out; None
        for function types. With `record`, each catalog type it names is
        recorded as a type reference: `List<Cipher>` names `Cipher`.
        """
        kind = node.type
        if kind == "user_type":
            return self.user_type(node, scope, record)
        if kind in ("nullable_type", "parenthesized_type", "type_projection"):
            found: Type | None = None
            for child in _named(node):
                if child.type in TYPE_NODES:
                    found = self.type_of(child, scope, record)
            return found
        if kind in ("function_type", "non_nullable_type", "type_arguments"):
            for child in _named(node):
                if child.type in TYPE_NODES or child.type in (
                    "function_type_parameters",
                    "type_arguments",
                ):
                    self.type_of(child, scope, record)
                elif child.type == "parameter":
                    for item in _named(child):
                        if item.type in TYPE_NODES:
                            self.type_of(item, scope, record)
            return None
        if kind == "function_type_parameters":
            for child in _named(node):
                if child.type in TYPE_NODES:
                    self.type_of(child, scope, record)
                elif child.type == "parameter":
                    for item in _named(child):
                        if item.type in TYPE_NODES:
                            self.type_of(item, scope, record)
            return None
        return None

    def user_type(self, node: Node, scope: Scope, record: bool) -> Type | None:
        """A type name, dotted or not: `Cipher`, `javax.crypto.Mac`."""
        identifiers: list[Node] = []
        for child in _named(node):
            if child.type == "type_identifier":
                identifiers.append(child)
            elif child.type == "type_arguments":
                self.type_of(child, scope, record)
        if not identifiers:
            return None
        parts = [self.text(i) for i in identifiers]
        found = self.dotted_type(parts, scope)
        if record and isinstance(found, Symbol) and self.catalog.is_type(found):
            self.record(found, identifiers[0], identifiers[-1], key=node)
        return found

    def dotted_type(self, parts: list[str], scope: Scope) -> Type | None:
        """The type named `parts[0].parts[1]…`: nested types or a package's."""
        found: Type | None = self.simple_type(parts[0], scope)
        if found is None:
            if len(parts) == 1:
                return None
            symbol = self.names.resolve_dotted(".".join(parts))
            return symbol if self.catalog.is_type(symbol) else None
        for part in parts[1:]:
            found = self.nested_type(found, part)
            if found is None:
                return None
        return found
