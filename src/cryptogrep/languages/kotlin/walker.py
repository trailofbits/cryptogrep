"""
The Kotlin walker: walks one file, binding each name once per declaration in
plain block scopes (Kotlin fixes the type of every variable where it is
declared), and records a usage site for each expression or type that names
a catalog symbol.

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
    Argument,
    Literal,
    Location,
    SiteValue,
    SourceFile,
    Symbol,
    UsageSite,
)
from ...scopes import (
    UNKNOWN,
    LocalFunction,
    LocalType,
    Scope,
    Type,
    Value,
    find_member,
    join_types,
)
from ...treesitter import node_text
from .names import SEPARATOR, Names
from .properties import getter_names, setter_name

T = TypeVar("T")
Node = tree_sitter.Node
NodeKey = tuple[int, int]

# Type names live apart from other names in a scope: `#Cipher`.
TYPE = "#"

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


# What a name in an expression refers to.
Ref = Value | TypeName | Package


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
        # The known value of each walked expression that has one.
        self.values: dict[NodeKey, Argument] = {}
        # The implicit receiver of each scope that has one, by the scope.
        self.receivers: dict[int, Receiver] = {}
        # Bodies walked after the code that sets up the file's names.
        self.deferred: list[Callable[[], Steps[None]]] = []

    def text(self, node: Node) -> str:
        return node_text(self.data, node)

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

    def arguments(self, site: SiteValue, values: list[Argument | None]) -> None:
        while values and values[-1] is None:
            values.pop()
        if values:
            self.sites[site.site] = dataclasses.replace(
                self.sites[site.site], arguments=tuple(values)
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
        self.complete(self.top_level(nodes, scope))
        while self.deferred:
            pending, self.deferred = self.deferred, []
            for steps in pending:
                self.complete(steps())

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
        self.receivers[id(cls.scope)] = Receiver(cls, frozenset({simple}))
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
                    continue
                name = _child(member, "simple_identifier")
                if name is not None:
                    self.add_method(
                        cls, self.text(name), self.result_type(member, scope)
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

    def add_method(self, cls: LocalType, name: str, found: Type | None) -> None:
        existing = cls.methods.get(name)
        if existing is not None and existing.returns != (found,):
            # Overloads with different result types.
            found = None
        cls.methods[name] = LocalFunction(returns=(found,))

    def declare_functions(self, nodes: list[Node], scope: Scope) -> None:
        """Binds the functions among `nodes`, of the file or of a block."""
        for node in nodes:
            if node.type == "function_declaration":
                if node.child_by_field_name("receiver") is not None:
                    continue
                name = _child(node, "simple_identifier")
                if name is None:
                    continue
                found = self.result_type(node, scope)
                existing = scope.get(self.text(name))
                if isinstance(existing, LocalFunction) and existing.returns != (found,):
                    found = None
                scope.bind(self.text(name), LocalFunction(returns=(found,)))

    # Walking declarations.

    def top_level(self, nodes: list[Node], scope: Scope) -> Steps[None]:
        """The file's declarations and, in a script, its statements."""
        yield from _nested(self.block(nodes, scope))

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
                if name is not None:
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
        if kind in TYPE_DECLARATIONS:
            name_node = _child(node, "type_identifier")
            simple = self.text(name_node) if name_node is not None else "Companion"
            nested = cls.types.get(simple)
            if nested is not None:
                yield from _nested(self.walk_type(nested))
        elif kind == "property_declaration":
            yield from _nested(self.property(node, initializers, cls))
        elif kind == "function_declaration":
            self.defer_function(node, cls.scope)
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
        if value is not None:
            found = yield from _nested(self.evaluate(value, Scope(inner)))
        delegate = _child(node, "property_delegate")
        if delegate is not None:
            for child in _named(delegate):
                yield from _nested(self.evaluate(child, Scope(inner)))
        for accessor in _named(node):
            if accessor.type in ("getter", "setter"):
                self.defer(partial(self.accessor, accessor, inner, receiver))
        if type_node is None and delegate is None:
            declared = _real(found)
        name = _child(declaration, "simple_identifier") if declaration else None
        if name is not None and receiver_node is None:
            if cls is None:
                known = None
                if value is not None and self.is_val(node):
                    known = self.known(value, inner)
                scope.bind(self.text(name), Value(declared, known))
            elif type_node is None:
                cls.fields[self.text(name)] = declared
        if cls is None and several is not None:
            for item in _named(several):
                name = _child(item, "simple_identifier")
                if name is not None:
                    scope.bind(self.text(name), UNKNOWN)

    def accessor(self, node: Node, scope: Scope, receiver: Type | None) -> Steps[None]:
        """A getter or setter of a property."""
        inner = Scope(scope)
        if receiver is not None:
            self.receivers[id(inner)] = Receiver(receiver)
        parameter = _child(node, "parameter_with_optional_type")
        if parameter is not None:
            name = _child(parameter, "simple_identifier")
            if name is not None:
                inner.bind(self.text(name), UNKNOWN)
        body = _child(node, "function_body")
        if body is not None:
            yield from _nested(self.function_body(body, Scope(inner)))

    def defer_function(self, node: Node, scope: Scope) -> None:
        self.defer(partial(self.function, node, scope))

    def function(self, node: Node, parent: Scope) -> Steps[None]:
        """A function: its types, parameters and body."""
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
            self.receivers[id(scope)] = Receiver(found, labels)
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
            yield from _nested(self.function_body(body, Scope(scope)))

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
        self.receivers[id(cls.scope)] = Receiver(cls)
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
        Walks statements in `scope`; returns the type of the last one if it
        is an expression. Local types and functions are known from the
        start of the block.
        """
        declared = self.declare(nodes, scope, "")
        for cls in declared:
            self.fill(cls)
        self.declare_functions(nodes, scope)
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
        return (yield from _nested(self.evaluate(node, scope)))

    def statements_of(self, node: Node | None, scope: Scope) -> Steps[Type | None]:
        """A control structure body: a block `{ … }` or one statement."""
        if node is None:
            return None
        if node.type == "statements":
            return (yield from _nested(self.block(_named(node), Scope(scope))))
        children = _named(node)
        if len(children) == 1 and children[0].type == "statements":
            return (yield from _nested(self.block(_named(children[0]), Scope(scope))))
        if len(children) == 1:
            return (yield from _nested(self.statement(children[0], Scope(scope))))
        yield from _nested(self.block(children, Scope(scope)))
        return None

    # Expressions.

    def evaluate(self, node: Node, scope: Scope) -> Steps[Type | None]:
        """Walks the expression `node`, recording sites, and returns its type."""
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
        the written value as argument 1 (for `=` only).
        """
        children = _named(node)
        if len(children) != 2:
            for child in children:
                yield from _nested(self.evaluate(child, scope))
            return
        target, value = children
        parts = _named(target)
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
        yield from _nested(self.evaluate(value, scope))
        if (
            site is not None
            and "".join(c.type for c in node.children if not c.is_named) == "="
        ):
            self.arguments(site, [self.known(value, scope)])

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
            receiver = self.receivers.get(id(current))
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
        if consequence is not None:
            inner = self.narrowed(scope, when_true)
            types.append((yield from _nested(self.statements_of(consequence, inner))))
        if alternative is not None:
            inner = self.narrowed(scope, when_false)
            types.append((yield from _nested(self.statements_of(alternative, inner))))
        if consequence is not None and not _completes(consequence):
            self.cast(scope, when_false)
        elif alternative is not None and not _completes(alternative):
            self.cast(scope, when_true)
        if consequence is None or alternative is None:
            return None
        return _join(types)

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
                types.append((yield from _nested(self.statements_of(child, scope))))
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

    def is_val(self, node: Node) -> bool:
        """Whether the property declaration `node` is a `val`."""
        kind = _child(node, "binding_pattern_kind")
        return kind is not None and self.text(kind) == "val"

    def known(self, node: Node, scope: Scope) -> Argument | None:
        """
        The value of the expression `node`, already walked, if it is known:
        a site's value, or a local initialised with a known value.
        """
        node = self.unwrap(node)
        found = self.values.get(_key(node))
        if found is not None:
            return found
        if node.type == "simple_identifier":
            binding = scope.lookup(self.text(node))
            if isinstance(binding, Value):
                return binding.known
        return None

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

    def lambda_(self, node: Node, scope: Scope) -> Steps[Type | None]:
        """A lambda: typed parameters have their types, others none."""
        inner = Scope(scope)
        parameters = _child(node, "lambda_parameters")
        if parameters is None:
            inner.bind("it", UNKNOWN)
        for parameter in _named(parameters):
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
            yield from _nested(self.callable_reference(current, scope))
            ref = None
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
                    # `X::class`.
                    ref = None
                    continue
                ref = None
                continue
            if name is None:
                return None
            ref = self.member_ref(ref, self.text(name), access, owner_node, scope)
        return ref

    def callable_reference(self, node: Node, scope: Scope) -> Steps[None]:
        """`Type::m`, `::f`, `X::class`."""
        return
        yield

    def this(self, node: Node, scope: Scope) -> Ref | None:
        """`this`, or `this@label`: the innermost implicit receiver (so labelled)."""
        label = _child(node, "type_identifier")
        wanted = self.text(label) if label is not None else None
        current: Scope | None = scope
        while current is not None:
            receiver = self.receivers.get(id(current))
            if receiver is not None and (wanted is None or wanted in receiver.labels):
                return Value(receiver.type, receiver.value)
            current = current.parent
        return None

    def first_name(self, node: Node, scope: Scope) -> Ref:
        """
        A simple name in an expression: a local, a member of an implicit
        receiver, a type of the file, an imported name, or else a package.
        """
        name = self.text(node)
        current: Scope | None = scope
        while current is not None:
            binding = current.get(name)
            if isinstance(binding, Value):
                return binding
            receiver = self.receivers.get(id(current))
            if receiver is not None:
                for owner in self.implicit_owners(receiver):
                    found = self.member_of(owner, name, method=False)
                    if isinstance(found, (Symbol, Getter, Value)):
                        return self.read(found, node, receiver.value)
            binding = current.get(TYPE + name)
            if isinstance(binding, (LocalType, Symbol)):
                return TypeName(binding)
            current = current.parent
        imported = self.names.lookup(name)
        if imported is not None:
            if self.catalog.is_type(imported):
                return TypeName(imported)
            return self.field_read(imported, node)
        return Package(name)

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
        target: Symbol | LocalFunction | TypeName | None = None
        receiver: SiteValue | None = None
        start, end = callee, callee
        if callee.type == "simple_identifier":
            target = self.function_named(callee, scope)
        elif callee.type == "navigation_expression":
            owner = next(iter(_named(callee)), None)
            navigation = _child(callee, "navigation_suffix")
            name = _child(navigation, "simple_identifier")
            if (
                owner is None
                or navigation is None
                or name is None
                or _operator(navigation) == "::"
            ):
                yield from _nested(self.evaluate(callee, scope))
            else:
                ref = yield from _nested(self.reference(owner, scope))
                target = self.method_of(ref, self.text(name))
                if isinstance(ref, Value) and isinstance(target, Symbol):
                    known = self.known(owner, scope)
                    receiver = known if isinstance(known, SiteValue) else None
                start, end = owner, name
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
            result = target.returns[0] if target.returns else None
        return Value(result)

    def function_named(
        self, node: Node, scope: Scope
    ) -> Symbol | LocalFunction | TypeName | None:
        """
        What `name(…)` calls: a local function, a function of an implicit
        receiver, a type of the file (its constructor), or an imported
        function or type.
        """
        name = self.text(node)
        current: Scope | None = scope
        while current is not None:
            binding = current.get(name)
            if isinstance(binding, LocalFunction):
                return binding
            if isinstance(binding, Value):
                # A value of a function type, or with `invoke`.
                return None
            receiver = self.receivers.get(id(current))
            if receiver is not None:
                owners: list[Type] = []
                if receiver.type is not None:
                    owners.append(receiver.type)
                if isinstance(receiver.type, KotlinType) and receiver.type.companion:
                    owners.append(receiver.type.companion)
                for owner in owners:
                    found = self.member_of(owner, name, method=True)
                    if isinstance(found, (Symbol, LocalFunction)):
                        return found
            binding = current.get(TYPE + name)
            if isinstance(binding, (LocalType, Symbol)):
                return TypeName(binding)
            current = current.parent
        imported = self.names.lookup(name)
        if imported is not None and self.catalog.is_type(imported):
            return TypeName(imported)
        return imported

    def method_of(
        self, ref: Ref | None, name: str
    ) -> Symbol | LocalFunction | TypeName | None:
        """What `x.name(…)` calls, where `x` refers to `ref`."""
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
        if isinstance(ref, Value):
            found = self.member_of(ref.type, name, method=True)
            if isinstance(found, (Symbol, LocalFunction)):
                return found
        return None

    def walk_arguments(
        self, node: Node | None, callee: Symbol | None, scope: Scope
    ) -> Steps[list[Argument | None]]:
        """
        Walks the arguments of a call (a call suffix or value arguments)
        and returns their known values by position.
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
        for argument in arguments:
            for child in _named(argument):
                yield from _nested(self.evaluate(child, Scope(scope)))
            values.append(None)
        return values

    # Types.

    def simple_type(self, name: str, scope: Scope) -> Type | None:
        """
        The type a simple name names: a type parameter, alias or type of
        the file (innermost first), a type nested in a catalog base of an
        enclosing class, else what the imports say.
        """
        current: Scope | None = scope
        while current is not None:
            binding = current.get(TYPE + name)
            if isinstance(binding, (LocalType, Symbol)):
                return binding
            receiver = self.receivers.get(id(current))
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
