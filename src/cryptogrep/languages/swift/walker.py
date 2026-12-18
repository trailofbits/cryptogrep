"""
The Swift walker tracks local values in lexical scopes and records a
usage site for each expression or type that names a catalog symbol.

Code nests deeper than recursion allows (closures in closures, long method
chains), so the walk is made of generators that yield the parts they need
done first (`_Task`), run from a stack (`Walker.complete`).
"""

from __future__ import annotations

import dataclasses
from collections.abc import Callable, Generator, Iterator
from dataclasses import dataclass, field
from typing import Any, Generic, TypeVar

import tree_sitter

from ...catalog import Catalog
from ...model import (
    MAX_ITEMS,
    MAX_LITERAL,
    MAX_PROPERTIES,
    Argument,
    ArrayValue,
    Literal,
    Location,
    ObjectValue,
    SiteValue,
    SourceFile,
    Symbol,
    Syntax,
    UsageSite,
)
from ...scopes import (
    UNKNOWN,
    LocalFunction,
    LocalType,
    Scope,
    Type,
    Value,
    arithmetic,
    find_member,
    join_types,
)
from ...treesitter import node_text
from .literals import integer_value, string_value
from .names import Names

T = TypeVar("T")
Node = tree_sitter.Node
NodeKey = tuple[int, int]

# Type names live apart from other names in a scope: `#SymmetricKey`.
TYPE = "#"
SEPARATOR = "."
# Objects nested deeper than this in a known value are not read.
MAX_DEPTH = 8

TYPE_DECLARATIONS = frozenset({"class_declaration", "protocol_declaration"})
STRINGS = frozenset(
    {"line_string_literal", "multi_line_string_literal", "raw_string_literal"}
)
INTEGERS = frozenset({"integer_literal", "hex_literal", "oct_literal", "bin_literal"})
# Nodes that name a type.
TYPE_NODES = frozenset(
    {
        "user_type",
        "optional_type",
        "implicitly_unwrapped_type",
        "opaque_type",
        "existential_type",
        "array_type",
        "dictionary_type",
        "tuple_type",
        "function_type",
        "protocol_composition_type",
        "metatype",
        "suppressed_constraint",
        "type_pack_expansion",
        "type_parameter_pack",
    }
)
# Nodes that are never walked.
SKIPPED = frozenset(
    {
        "comment",
        "multiline_comment",
        "import_declaration",
        "diagnostic",
        "modifiers",
        "attribute",
        "operator_declaration",
        "precedence_group_declaration",
        "associatedtype_declaration",
    }
)
# Methods that change the collection they are called on.
MUTATORS = frozenset(
    {
        "merge",
        "updateValue",
        "removeValue",
        "removeAll",
        "append",
        "insert",
        "remove",
        "removeFirst",
        "removeLast",
    }
)
# Operators whose operands have one type.
EQUALITY = frozenset({"==", "!=", "===", "!=="})
# Members that name the type itself.
METATYPE = frozenset({"Type", "Protocol"})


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
class SwiftType(LocalType):
    """
    A class, struct, enum, actor or protocol of the scanned file, or the
    extensions of a catalog type: its nested types, the values of its
    constant properties, the type arguments of its properties' types, the
    scope of its body and its declarations. `extended` is the catalog type
    that extensions extend.
    """

    types: dict[str, SwiftType] = field(default_factory=dict)
    constants: dict[str, Argument] = field(default_factory=dict)
    arguments: dict[str, tuple[SiteValue | None, ...]] = field(default_factory=dict)
    scope: Scope = field(default_factory=Scope)
    nodes: list[Node] = field(default_factory=list)
    extended: Symbol | None = None


@dataclass(eq=False)
class GenericParameter(LocalType):
    """A generic parameter, with the members of the catalog types it conforms to."""


@dataclass(frozen=True)
class GenericValue(Value):
    """
    A value of a generic catalog type with known type arguments, from the
    name's annotation or initial value (`let h: HMAC<SHA256>`): the type
    reference sites of the types they name.
    """

    type_arguments: tuple[SiteValue | None, ...] = ()


@dataclass(frozen=True)
class TypeName:
    """A name that names a type, as the qualifier of a member or a callee."""

    type: Type


@dataclass(frozen=True)
class ModuleName:
    """An imported module's name, as in `CryptoKit.SHA256`."""

    name: str


@dataclass(frozen=True)
class Member:
    """
    A catalog name not yet recorded: a function, a member or a constant.
    `receiver` is the value of the expression it is a member of, and
    `type_arguments` those of the receiver's declared type.
    """

    symbol: Symbol
    receiver: SiteValue | None = None
    instance: bool = False
    type_arguments: tuple[SiteValue | None, ...] = ()


# What a name or an expression refers to.
Ref = Value | TypeName | ModuleName | Member | LocalFunction


@dataclass(frozen=True)
class Callee:
    """What a call calls, and the type arguments it was given."""

    target: Ref | None
    type_arguments: tuple[SiteValue | None, ...] = ()
    construct: bool = False


def _key(node: Node) -> NodeKey:
    return (node.start_byte, node.end_byte)


def _named(node: Node | None) -> list[Node]:
    if node is None:
        return []
    return [child for child in node.named_children if child.type not in SKIPPED]


def _fields(node: Node) -> Iterator[tuple[str | None, Node]]:
    """The children of `node` with their field names."""
    for index, child in enumerate(node.children):
        yield node.field_name_for_child(index), child


def _type_child(node: Node) -> Node | None:
    """The type a parameter or annotation names."""
    return next((c for c in node.named_children if c.type in TYPE_NODES), None)


def _result_type(node: Node) -> Node | None:
    """The result type of a function declaration: the type after `->`."""
    arrow = False
    for child in node.children:
        if child.type == "->":
            arrow = True
        elif arrow and child.type in TYPE_NODES:
            return child
    return None


def _keyword(node: Node) -> str:
    """`class`, `struct`, `enum`, `actor`, `extension` or `protocol`."""
    kind = node.child_by_field_name("declaration_kind")
    if kind is not None:
        return kind.type
    return "protocol" if node.type == "protocol_declaration" else "class"


def _body(node: Node) -> Node | None:
    return node.child_by_field_name("body")


def _members(body: Node | None) -> list[Node]:
    """The declarations of a type body, enum cases included."""
    return _named(body)


def _statements(node: Node | None) -> list[Node]:
    """The statements of a body: the children of its `statements` node."""
    if node is None:
        return []
    found: list[Node] = []
    for child in _named(node):
        if child.type == "statements":
            found.extend(_named(child))
    return found


def _branches(current: Node) -> tuple[list[Node], list[Node], Node | None]:
    branches: list[list[Node]] = [[]]
    for child in current.named_children:
        if child.type == "else":
            branches.append([])
        elif child.type == "statements":
            branches[-1].append(child)
    nested = next((c for c in current.named_children if c.type == "if_statement"), None)
    first = branches[0]
    rest = [n for branch in branches[1:] for n in branch]
    return first, rest, nested


@dataclass
class _Compilation:
    entry: Scope
    reachable: bool
    ends: list[Scope] = field(default_factory=list)
    exhaustive: bool = False

    def advance(
        self, directive: str, scope: Scope, reachable: bool
    ) -> tuple[Scope, bool]:
        if directive not in ("#elseif", "#else", "#endif"):
            return scope, reachable
        if reachable:
            self.ends.append(scope)
        if directive != "#endif":
            self.exhaustive = directive == "#else"
            return self.entry.fork(), self.reachable
        if not self.exhaustive and self.reachable:
            self.ends.append(self.entry)
        if self.ends:
            self.entry.join(self.ends)
        return self.entry, bool(self.ends)


def assigned_in(
    node: Node, text: Callable[[Node], str], *, indirect: bool = False
) -> frozenset[str]:
    """
    The names that code under `node` assigns to, passes as `&name`, or
    changes with a collection's mutating method (`q[k] = v`,
    `q.merge(…)`), closures and nested functions included.
    """
    names: set[str] = set()
    stack = [node]
    while stack:
        current = stack.pop()
        kind = current.type
        if (
            indirect
            and kind in ("lambda_literal", "function_declaration")
            and current != node
        ):
            names.update(assigned_in(current, text))
            continue
        if kind == "assignment":
            target = current.child_by_field_name("target")
            inner = next(iter(_named(target)), None)
            if indirect and inner and inner.type == "simple_identifier":
                stack.extend(current.named_children)
                continue
            if inner is not None and inner.type == "call_expression":
                # `q[k] = v`.
                inner = next(iter(_named(inner)), None)
            if inner is not None and inner.type == "simple_identifier":
                names.add(text(inner))
        elif kind == "prefix_expression":
            operator = current.child_by_field_name("operation")
            target = current.child_by_field_name("target")
            if (
                operator is not None
                and operator.type == "&"
                and target is not None
                and target.type == "simple_identifier"
            ):
                names.add(text(target))
        elif kind == "call_expression":
            callee = next(iter(_named(current)), None)
            if callee is not None and callee.type == "navigation_expression":
                owner = callee.child_by_field_name("target")
                name = _suffix(callee)
                if (
                    owner is not None
                    and owner.type == "simple_identifier"
                    and name is not None
                    and text(name) in MUTATORS
                ):
                    names.add(text(owner))
        stack.extend(current.named_children)
    return frozenset(names)


def _suffix(node: Node) -> Node | None:
    """The member name of a navigation expression (`seal` in `AES.GCM.seal`)."""
    suffix = node.child_by_field_name("suffix")
    if suffix is None:
        return None
    return suffix.child_by_field_name("suffix")


class Walker:
    """
    Walks one Swift file. The types, functions and properties a file
    declares are known before any code is walked, since Swift code can use
    them before their declarations: first the declarations, then the
    initial values of properties and the file's top-level code, then the
    bodies of functions, methods and computed properties.
    """

    def __init__(
        self, file: SourceFile, data: bytes, catalog: Catalog, names: Names
    ) -> None:
        self.file = file
        self.data = data
        self.catalog = catalog
        self.names = names
        self.sites: list[UsageSite] = []
        # The known value of each walked expression that has one: a site's
        # value, or a conversion's.
        self.values: dict[NodeKey, Argument] = {}
        # Each type of the file by the scope of its body.
        self.type_scopes: dict[int, SwiftType] = {}
        # The extensions of catalog types, by the type's name, and of types
        # the file does not see, by their declaration.
        self.extensions: dict[str, SwiftType] = {}
        self.unknown_extensions: dict[NodeKey, SwiftType] = {}
        # The names assigned in the function being walked: its locals with
        # these names are not known.
        self.assigned: frozenset[str] = frozenset()
        self.changed: frozenset[str] = frozenset()
        # The result types of the functions being walked, innermost last.
        self.results: list[Type | None] = []
        # Bodies walked after the code that sets up the file's names.
        self.deferred: list[Callable[[], Steps[None]]] = []
        # The sites of calls, whose results conversions do not carry.
        self.calls: set[int] = set()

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

    def type_arguments(
        self, site: SiteValue, arguments: tuple[SiteValue | None, ...]
    ) -> None:
        values = list(arguments)
        while values and values[-1] is None:
            values.pop()
        if values:
            self.sites[site.site] = dataclasses.replace(
                self.sites[site.site], type_arguments=tuple(values)
            )

    def hint(self, value: Argument | None) -> str | int | Symbol | None:
        """An argument value as `Catalog.returns` takes it."""
        if isinstance(value, Literal):
            return value.value
        if isinstance(value, SiteValue):
            return self.sites[value.site].target
        return None

    # The file and its types.

    def program(self, root: Node) -> None:
        scope = Scope()
        nodes = _named(root)
        self.assigned = assigned_in(root, self.text)
        declared = self.declare(nodes, scope)
        self.prepare(declared, nodes, scope)
        self.complete(self.statements(nodes, scope))
        while self.deferred:
            pending, self.deferred = self.deferred, []
            for steps in pending:
                self.complete(steps())

    def declare(self, nodes: list[Node], scope: Scope) -> list[SwiftType]:
        """
        Declares the types and functions of `nodes` in `scope`, and their
        nested types; extensions are added once all types are declared.
        """
        declared: list[SwiftType] = []
        for node in nodes:
            if node.type in TYPE_DECLARATIONS and _keyword(node) != "extension":
                declared.append(self.declare_type(node, scope, ""))
            elif node.type == "function_declaration":
                name = node.child_by_field_name("name")
                if name is not None:
                    scope.bind(self.text(name), LocalFunction((None,)))
            elif node.type == "property_declaration":
                for name, _, _ in self.bindings(node):
                    for identifier in self.bound_names(name):
                        scope.bind(self.text(identifier), UNKNOWN)
        return declared

    def declare_type(self, node: Node, parent: Scope, outer: str) -> SwiftType:
        name_node = node.child_by_field_name("name")
        simple = self.text(name_node) if name_node is not None else ""
        name = f"{outer}.{simple}" if outer else simple
        cls = SwiftType(name=name, scope=Scope(parent), nodes=[node])
        self.type_scopes[id(cls.scope)] = cls
        if simple:
            parent.bind(TYPE + simple, cls)
        self.declare_generics(node, cls.scope)
        for member in _members(_body(node)):
            if member.type in TYPE_DECLARATIONS and _keyword(member) != "extension":
                nested = self.declare_type(member, cls.scope, name)
                cls.types[nested.name.rsplit(".", 1)[-1]] = nested
        return cls

    def declare_generics(self, node: Node, scope: Scope) -> None:
        """Binds the generic parameters of a declaration, to members filled in later."""
        for child in node.named_children:
            if child.type == "type_parameters":
                for parameter in child.named_children:
                    if parameter.type != "type_parameter":
                        continue
                    name = next(
                        (
                            c
                            for c in parameter.named_children
                            if c.type == "type_identifier"
                        ),
                        None,
                    )
                    if name is not None:
                        text = self.text(name)
                        scope.bind(TYPE + text, GenericParameter(text))

    def constrain_generics(self, node: Node, scope: Scope, record: bool) -> None:
        """
        Gives each generic parameter the members of the catalog types it is
        constrained to, in `<H: HashFunction>` or `where H: HashFunction`;
        with `record`, the constraints are type references.
        """
        constraints: list[tuple[str, Node]] = []
        for child in node.named_children:
            if child.type == "type_parameters":
                for parameter in child.named_children:
                    children = parameter.named_children
                    name = next(
                        (c for c in children if c.type == "type_identifier"), None
                    )
                    bound = _type_child(parameter)
                    if name is not None and bound is not None:
                        constraints.append((self.text(name), bound))
            elif child.type == "type_constraints":
                for constraint in child.named_children:
                    inner = next(iter(constraint.named_children), None)
                    if inner is None or inner.type != "inheritance_constraint":
                        if inner is not None:
                            for part in inner.named_children:
                                if part.type in TYPE_NODES:
                                    self.type_of(part, scope, record)
                        continue
                    constrained = inner.child_by_field_name("constrained_type")
                    bound = _type_child(inner)
                    if constrained is not None and bound is not None:
                        constraints.append((self.text(constrained), bound))
        for name, bound in constraints:
            found = self.type_of(bound, scope, record)
            binding = scope.lookup(TYPE + name)
            if isinstance(binding, GenericParameter) and found is not None:
                binding.embedded.append(found)

    def prepare(
        self, declared: list[SwiftType], nodes: list[Node], scope: Scope
    ) -> None:
        """
        Fills in the members of the declared types, adds the extensions in
        `nodes`, and gives the file's functions and properties their
        declared types.
        """
        for node in nodes:
            if node.type == "typealias_declaration":
                self.alias(node, scope, record=False)
        for node in nodes:
            if node.type in TYPE_DECLARATIONS and _keyword(node) == "extension":
                self.extend(node, scope)
        extensions = [*self.extensions.values(), *self.unknown_extensions.values()]
        # Types nested in extensions are declared by `extend`.
        everything: list[SwiftType] = []
        pending = [*declared, *(n for e in extensions for n in e.types.values())]
        while pending:
            cls = pending.pop(0)
            if cls not in everything:
                everything.append(cls)
                pending.extend(cls.types.values())
        for cls in everything + extensions:
            self.fill(cls)
        for node in nodes:
            self.fill_declaration(node, scope, None)
        for _ in range(2):
            for cls in everything:
                self.find_constants(cls)

    def extend(self, node: Node, scope: Scope) -> SwiftType | None:
        """Adds an extension to the local type or catalog type it extends."""
        name = node.child_by_field_name("name")
        if name is None:
            return None
        found = self.type_of(name, scope, record=False)
        if isinstance(found, SwiftType):
            cls = found
        elif not isinstance(found, Symbol):
            # A type the file does not see: its members are still the
            # file's, and its bodies are walked.
            cls = SwiftType(name=self.text(name), scope=Scope(scope))
            self.type_scopes[id(cls.scope)] = cls
            self.unknown_extensions[_key(node)] = cls
        else:
            existing = self.extensions.get(found.name)
            if existing is None:
                existing = SwiftType(
                    name=found.name, scope=Scope(scope), extended=found
                )
                existing.embedded.append(found)
                self.type_scopes[id(existing.scope)] = existing
                self.extensions[found.name] = existing
            cls = existing
            self.declare_generics(node, cls.scope)
        cls.nodes.append(node)
        for member in _members(_body(node)):
            if member.type in TYPE_DECLARATIONS and _keyword(member) != "extension":
                nested = self.declare_type(member, cls.scope, cls.name)
                cls.types[nested.name.rsplit(".", 1)[-1]] = nested
        return cls

    def fill(self, cls: SwiftType) -> None:
        """Fills in the bases and members of `cls` from its declarations."""
        scope = cls.scope
        for node in cls.nodes:
            self.constrain_generics(node, scope, record=False)
            for child in node.named_children:
                if child.type == "inheritance_specifier":
                    base = _type_child(child)
                    found = (
                        self.type_of(base, scope, False) if base is not None else None
                    )
                    if found is not None and found is not cls:
                        cls.embedded.append(found)
            if node.type == "class_declaration" and _keyword(node) == "enum":
                self.enum_cases(cls, _body(node))
            for member in _members(_body(node)):
                self.fill_declaration(member, scope, cls)

    def enum_cases(self, cls: SwiftType, body: Node | None) -> None:
        for member in _members(body):
            if member.type == "enum_entry":
                for name, child in _fields(member):
                    if name == "name" and child.type == "simple_identifier":
                        self.add_field(cls, self.text(child), cls)

    def fill_declaration(self, node: Node, scope: Scope, cls: SwiftType | None) -> None:
        """Gives a declared function, property or type alias its declared type."""
        kind = node.type
        if kind == "function_declaration":
            name = node.child_by_field_name("name")
            if name is None:
                return
            inner = Scope(scope)
            self.declare_generics(node, inner)
            self.constrain_generics(node, inner, record=False)
            result = _result_type(node)
            found = self.type_of(result, inner, False) if result is not None else None
            if isinstance(found, GenericParameter):
                found = None
            previous = scope.get(self.text(name))
            function = self.function(cls, scope, self.text(name), found)
            if cls is None and not (
                isinstance(previous, LocalFunction) and previous.declaration is not None
            ):
                function = dataclasses.replace(
                    function,
                    declaration=node.start_byte,
                    literal=self.literal_return(node),
                )
            if cls is not None:
                cls.methods[self.text(name)] = function
            scope.bind(self.text(name), function)
        elif kind == "property_declaration":
            for name, annotation, _ in self.bindings(node):
                found = None
                if annotation is not None:
                    found = self.type_of(annotation, scope, False)
                for identifier in self.bound_names(name):
                    if cls is not None:
                        self.add_field(cls, self.text(identifier), found)
                    else:
                        scope.bind(self.text(identifier), Value(found))
        elif kind == "typealias_declaration" and cls is not None:
            self.alias(node, scope, record=False)

    def literal_return(self, node: Node) -> Literal | None:
        result = _result_type(node)
        if (
            not result
            or self.text(result) not in ("Int", "String")
            or any(c.type == "parameter" for c in node.named_children)
        ):
            return None
        statements = _statements(node.child_by_field_name("body"))
        if len(statements) != 1:
            return None
        value = statements[0]
        if value.type == "control_transfer_statement":
            value = value.child_by_field_name("result") or value
        return self.literal(value)

    def function(
        self, cls: SwiftType | None, scope: Scope, name: str, found: Type | None
    ) -> LocalFunction:
        """A function's binding; overloads with different results give None."""
        existing = cls.methods.get(name) if cls is not None else scope.get(name)
        if isinstance(existing, LocalFunction) and existing.returns != (None,):
            if existing.returns != (found,):
                found = None
        return LocalFunction((found,))

    def add_field(self, cls: SwiftType, name: str, found: Type | None) -> None:
        cls.fields[name] = found
        cls.scope.bind(name, Value(found))

    def alias(self, node: Node, scope: Scope, record: bool) -> None:
        """`typealias Key = SymmetricKey`: `Key` names the type."""
        name = node.child_by_field_name("name")
        value = node.child_by_field_name("value")
        if value is None:
            value = _type_child(node)
        if name is None or value is None:
            return
        found = self.type_of(value, scope, record)
        if found is not None:
            scope.bind(TYPE + self.text(name), found)

    def find_constants(self, cls: SwiftType) -> None:
        """
        Finds the values of the constant properties of `cls`: `let`s whose
        initial value is a literal or another constant.
        """
        for node in cls.nodes:
            for member in _members(_body(node)):
                if member.type != "property_declaration" or not self.is_let(member):
                    continue
                for name, _, value in self.bindings(member):
                    if value is None or name.type != "pattern":
                        continue
                    known = self.constant(value, cls)
                    for identifier in self.bound_names(name):
                        if known is not None:
                            text = self.text(identifier)
                            cls.constants[text] = known
                            cls.scope.bind(text, Value(cls.fields.get(text), known))

    def constant(self, node: Node, cls: SwiftType) -> Literal | None:
        node = self.unwrap(node)
        literal = self.literal(node)
        if literal is not None:
            return literal
        if node.type == "simple_identifier":
            found = cls.constants.get(self.text(node))
            return found if isinstance(found, Literal) else None
        return None

    def is_let(self, node: Node) -> bool:
        pattern = next(
            (c for c in node.named_children if c.type == "value_binding_pattern"), None
        )
        return pattern is not None and pattern.text == b"let"

    def bindings(self, node: Node) -> list[tuple[Node, Node | None, Node | None]]:
        """
        The names a property declaration binds, each with its type
        annotation and initial value: `let a: T = x, b = y`.
        """
        found: list[tuple[Node, Node | None, Node | None]] = []
        name: Node | None = None
        annotation: Node | None = None
        value: Node | None = None
        for field_name, child in _fields(node):
            if field_name == "name":
                if name is not None:
                    found.append((name, annotation, value))
                name, annotation, value = child, None, None
            elif child.type == "type_annotation":
                annotation = _type_child(child)
            elif field_name in ("value", "computed_value"):
                value = child
        if name is not None:
            found.append((name, annotation, value))
        return found

    def bound_names(self, pattern: Node) -> list[Node]:
        """The identifiers a pattern binds: `x`, or `a` and `b` in `(a, b)`."""
        found: list[Node] = []
        stack = [pattern]
        while stack:
            current = stack.pop()
            if current.type == "simple_identifier":
                found.append(current)
            else:
                stack.extend(reversed(current.named_children))
        return found

    # Walking declarations.

    def statements(self, nodes: list[Node], scope: Scope) -> Steps[bool]:
        """Walk conditional compilation arms from the same incoming state."""
        groups: list[_Compilation] = []
        reachable = True
        for node in nodes:
            if node.type != "directive":
                continues = yield from _nested(self.statement(node, scope))
                reachable = reachable and continues
                if node.type != "control_transfer_statement":
                    continue
                # The grammar can attach a following directive to a bare return.
                result = node.child_by_field_name("result")
                if result is None or result.type != "directive":
                    continue
                node = result
            directive = next((c.type for c in node.children), "")
            if directive == "#if":
                groups.append(_Compilation(scope, reachable))
                scope = scope.fork()
            elif groups:
                group = groups.pop() if directive == "#endif" else groups[-1]
                scope, reachable = group.advance(directive, scope, reachable)
        while groups:
            scope, reachable = groups.pop().advance("#endif", scope, reachable)
        return reachable

    def walk_type(self, node: Node, scope: Scope) -> Steps[None]:
        """
        Walks a type declaration or extension: its header and the initial
        values of its properties now, its function bodies later.
        """
        if _keyword(node) == "extension":
            name = node.child_by_field_name("name")
            found = None
            if name is not None:
                found = self.type_of(name, scope, record=True)
            if isinstance(found, SwiftType):
                cls = found
            elif isinstance(found, Symbol):
                cls = self.extensions.get(found.name)
            else:
                cls = self.unknown_extensions.get(_key(node))
        else:
            name = node.child_by_field_name("name")
            binding = scope.lookup(TYPE + self.text(name)) if name is not None else None
            cls = binding if isinstance(binding, SwiftType) else None
        if cls is None:
            return
        inner = cls.scope
        self.constrain_generics(node, inner, record=True)
        for child in node.named_children:
            if child.type == "inheritance_specifier":
                base = _type_child(child)
                if base is not None:
                    self.type_of(base, inner)
        for member in _members(_body(node)):
            yield from _nested(self.member(member, cls))

    def member(self, node: Node, cls: SwiftType) -> Steps[None]:
        kind = node.type
        scope = cls.scope
        if kind in TYPE_DECLARATIONS:
            yield from _nested(self.walk_type(node, scope))
        elif kind == "property_declaration":
            yield from _nested(self.property(node, scope, cls))
        elif kind in (
            "function_declaration",
            "init_declaration",
            "deinit_declaration",
            "subscript_declaration",
            "protocol_function_declaration",
        ):
            yield from _nested(self.function_declaration(node, scope, cls, later=True))
        elif kind == "enum_entry":
            for child in node.named_children:
                if child.type == "enum_type_parameters":
                    for item in child.named_children:
                        if item.type in TYPE_NODES:
                            self.type_of(item, scope)
                elif child.type != "simple_identifier":
                    yield from _nested(self.expression(child, scope))
        elif kind == "typealias_declaration":
            self.alias(node, scope, record=True)
        elif kind == "protocol_property_declaration":
            annotation = next(
                (c for c in node.named_children if c.type == "type_annotation"), None
            )
            if annotation is not None:
                found = _type_child(annotation)
                if found is not None:
                    self.type_of(found, scope)

    def defer(
        self,
        method: Callable[[Node, Scope, SwiftType | None], Steps[None]],
        node: Node,
        scope: Scope,
        cls: SwiftType | None,
    ) -> None:
        self.deferred.append(lambda: method(node, scope, cls))

    def property(self, node: Node, scope: Scope, cls: SwiftType | None) -> Steps[None]:
        """
        A property or variable declaration: its annotations are type
        references, its initial values are walked (a computed property's
        body later), and its names are bound to their types.
        """
        local = cls is None and scope.parent is not None
        for name, annotation, value in self.bindings(node):
            declared = None
            if annotation is not None:
                declared = self.type_of(annotation, scope)
            if value is not None and value.type == "computed_property":
                self.defer(self.accessors, value, scope, None)
                continue
            found = None
            known = None
            if value is not None:
                # The elements of `let a: [T] = [.x]` are Ts.
                context = declared or self.element_type(annotation, scope)
                found = yield from _nested(self.evaluate(value, Scope(scope), context))
            arguments = self.declared_arguments(annotation, declared, value)
            identifiers = self.bound_names(name)
            constant = self.is_let(node)
            if name.type == "pattern" and len(identifiers) == 1 and value is not None:
                text = self.text(identifiers[0])
                # A `let` is never assigned again.
                if constant or text not in self.assigned:
                    known = self.known(value, scope)
            if len(identifiers) != 1:
                found = None
            for identifier in identifiers:
                text = self.text(identifier)
                bound = declared if annotation is not None else found
                if cls is not None:
                    # A `let` property keeps its initial value, also a
                    # library constant's (`static let algorithm =
                    # SecKeyAlgorithm.rsaSignatureRaw`).
                    if constant and known is not None:
                        cls.constants.setdefault(text, known)
                    if annotation is None:
                        cls.fields[text] = bound
                    if arguments:
                        cls.arguments[text] = arguments
                    cls.scope.bind(
                        text,
                        self.generic_value(
                            cls.fields.get(text), cls.constants.get(text), arguments
                        ),
                    )
                elif local or annotation is None or known is not None:
                    scope.bind(text, self.generic_value(bound, known, arguments))
            for child in node.named_children:
                if child.type == "willset_didset_block":
                    self.defer(self.accessors, child, scope, None)

    def element_type(self, node: Node | None, scope: Scope) -> Type | None:
        """The element type of the array type `node` (`[T]`, `[T]?`)."""
        while node is not None and node.type in (
            "optional_type",
            "implicitly_unwrapped_type",
        ):
            node = _type_child(node) or next(iter(node.named_children), None)
        if node is None or node.type != "array_type":
            return None
        element = _type_child(node)
        return self.type_of(element, scope, False) if element is not None else None

    def declared_arguments(
        self, annotation: Node | None, declared: Type | None, value: Node | None
    ) -> tuple[SiteValue | None, ...]:
        """
        The type arguments of a name's type, from its annotation (already
        recorded), or else its initial value's site (already walked). A
        construction without written type arguments takes the annotation's:
        `let h: HMAC<SHA256> = HMAC(key: k)`.
        """
        arguments = self.written_arguments(annotation)
        initial = None
        if value is not None:
            initial = self.values.get(_key(self.unwrap(value)))
        if not isinstance(initial, SiteValue):
            return arguments
        site = self.sites[initial.site]
        if not arguments:
            return site.type_arguments
        if site.construction and not site.type_arguments and site.target == declared:
            self.type_arguments(initial, arguments)
        return arguments

    def written_arguments(self, node: Node | None) -> tuple[SiteValue | None, ...]:
        """The type arguments of the recorded type `node` (`HMAC<SHA256>?`)."""
        while node is not None and node.type in (
            "optional_type",
            "implicitly_unwrapped_type",
        ):
            node = _type_child(node) or next(iter(node.named_children), None)
        if node is None:
            return ()
        site = self.values.get(_key(node))
        return (
            self.sites[site.site].type_arguments if isinstance(site, SiteValue) else ()
        )

    @staticmethod
    def generic_value(
        found: Type | None,
        known: Argument | None,
        arguments: tuple[SiteValue | None, ...],
    ) -> Value:
        if arguments:
            return GenericValue(found, known, arguments)
        return Value(found, known)

    def accessors(self, node: Node, scope: Scope, cls: SwiftType | None) -> Steps[None]:
        """The getters, setters and observers of a property, or its body."""
        statements = _statements(node)
        if statements:
            yield from _nested(self.body(statements, Scope(scope), None, node))
        for child in node.named_children:
            if child.type in (
                "computed_getter",
                "computed_setter",
                "computed_modify",
                "willset_clause",
                "didset_clause",
            ):
                yield from _nested(
                    self.body(_statements(child), Scope(scope), None, child)
                )

    def function_declaration(
        self, node: Node, parent: Scope, cls: SwiftType | None, later: bool = False
    ) -> Steps[None]:
        """
        A function, method, `init`, `deinit` or subscript: its signature,
        and its body, now or (with `later`) once the file's names are set up.
        """
        scope = Scope(parent)
        self.declare_generics(node, scope)
        self.constrain_generics(node, scope, record=True)
        self.parameters(node, scope)
        result_node = _result_type(node)
        if result_node is None and node.type == "subscript_declaration":
            result_node = _type_child(node)
        result = self.type_of(result_node, scope) if result_node is not None else None
        if isinstance(result, GenericParameter):
            result = None
        top = parent.parent is None or cls is not None
        if later:
            self.deferred.append(lambda: self.function_body(node, scope, result, top))
        else:
            yield from _nested(self.function_body(node, scope, result, top))

    def function_body(
        self, node: Node, scope: Scope, result: Type | None, top: bool
    ) -> Steps[None]:
        """The body of a function whose result is of type `result`."""
        assigned = self.assigned
        if top:
            self.assigned = assigned_in(node, self.text, indirect=True)
            self.changed = assigned_in(node, self.text)
        try:
            body = node.child_by_field_name("body")
            if body is not None:
                yield from _nested(self.body(_statements(body), scope, result, body))
            for child in node.named_children:
                if child.type == "computed_property":
                    yield from _nested(self.accessors(child, scope, None))
        finally:
            self.assigned = assigned

    def parameters(self, node: Node, scope: Scope) -> None:
        """Binds a function's parameters to their declared types."""
        for parameter in node.named_children:
            if parameter.type != "parameter":
                continue
            type_node = _type_child(parameter)
            found = self.type_of(type_node, scope) if type_node is not None else None
            name = next(
                (
                    child
                    for field_name, child in _fields(parameter)
                    if field_name == "name" and child.type == "simple_identifier"
                ),
                None,
            )
            variadic = any(child.type == "..." for child in parameter.children)
            if name is not None:
                arguments = () if variadic else self.written_arguments(type_node)
                bound = None if variadic else found
                scope.bind(self.text(name), self.generic_value(bound, None, arguments))
        for field_name, child in _fields(node):
            if field_name == "default_value":
                self.complete(self.evaluate(child, Scope(scope)))

    def body(
        self, statements: list[Node], scope: Scope, result: Type | None, node: Node
    ) -> Steps[None]:
        """
        A body of code whose `return` gives a value of type `result`; a body
        that is a single expression is that value.
        """
        self.results.append(result)
        try:
            if len(statements) == 1 and statements[0].type not in STATEMENT_TYPES:
                yield from _nested(self.evaluate(statements[0], Scope(scope), result))
            else:
                yield from _nested(self.block(statements, scope))
        finally:
            self.results.pop()

    # Statements.

    def block(self, nodes: list[Node], scope: Scope) -> Steps[bool]:
        """Statements in one scope; its functions are known from its start."""
        for node in nodes:
            if node.type == "function_declaration":
                name = node.child_by_field_name("name")
                if name is not None:
                    self.fill_declaration(node, scope, None)
        return (yield from self.statements(nodes, scope))

    def statement(self, node: Node, scope: Scope) -> Steps[bool]:
        kind = node.type
        if kind in SKIPPED:
            return True
        if kind == "statements":
            return (yield from _nested(self.block(_named(node), scope)))
        elif kind in ("if_statement", "guard_statement"):
            completes = yield from _nested(self.conditional(node, scope))
            return completes if kind == "if_statement" else True
        elif kind == "control_transfer_statement":
            yield from self.control_transfer(node, scope)
            return False
        elif kind == "labeled_statement":
            for child in _named(node):
                if child.type != "statement_label":
                    yield from _nested(self.statement(child, scope))
        else:
            yield from self.ordinary_statement(node, scope)
        return True

    def control_transfer(self, node: Node, scope: Scope) -> Steps[None]:
        result = node.child_by_field_name("result")
        expected = self.results[-1] if self.results else None
        for child in _named(node):
            context = expected if child == result else None
            yield from _nested(self.evaluate(child, Scope(scope), context))

    def ordinary_statement(self, node: Node, scope: Scope) -> Steps[None]:
        kind = node.type
        if kind == "property_declaration":
            yield from _nested(self.property(node, scope, None))
        elif kind in TYPE_DECLARATIONS:
            if scope.parent is not None:
                self.local_type(node, scope)
            yield from _nested(self.walk_type(node, scope))
        elif kind == "function_declaration":
            later = scope.parent is None
            yield from _nested(self.function_declaration(node, scope, None, later))
        elif kind == "typealias_declaration":
            self.alias(node, scope, record=True)
        elif kind in (
            "while_statement",
            "repeat_while_statement",
            "for_statement",
            "switch_statement",
            "do_statement",
        ):
            scope.invalidate(assigned_in(node, self.text))
            yield from self.loop_or_switch(node, scope.fork())
        else:
            yield from _nested(self.evaluate(node, scope.block()))

    def loop_or_switch(self, node: Node, scope: Scope) -> Steps[None]:
        kind = node.type
        if kind == "while_statement":
            yield from _nested(self.conditional(node, scope))
        elif kind == "switch_statement":
            yield from _nested(self.switch(node, scope))
        elif kind == "for_statement":
            yield from _nested(self.for_statement(node, scope))
        elif kind == "repeat_while_statement":
            yield from _nested(self.block(_statements(node), Scope(scope)))
            condition = node.child_by_field_name("condition")
            if condition is not None:
                yield from _nested(self.evaluate(condition, Scope(scope)))
        elif kind == "do_statement":
            yield from _nested(self.do_statement(node, scope))

    def local_type(self, node: Node, scope: Scope) -> None:
        """A type declared in a function: visible from its declaration on."""
        if _keyword(node) == "extension":
            cls = self.extend(node, scope)
            if cls is not None:
                self.fill(cls)
            return
        cls = self.declare_type(node, scope, "")
        everything = [cls]
        pending = list(cls.types.values())
        while pending:
            nested = pending.pop(0)
            everything.append(nested)
            pending.extend(nested.types.values())
        for one in everything:
            self.fill(one)
        for _ in range(2):
            for one in everything:
                self.find_constants(one)

    def conditional(self, node: Node, scope: Scope) -> Steps[bool]:
        """
        `if`, `guard` and `while`, with the names their conditions bind
        (`if let k = opt`, `guard let k = opt else { return }`): in the
        branch for `if` and `while`, and after the statement for `guard`.
        """
        ends = []
        current: Node | None = node
        while current is not None:
            guard = current.type == "guard_statement"
            yes = scope.fork()
            tested = scope if guard else yes.block()
            yield from _nested(self.conditions(current, tested))
            first, rest, nested = _branches(current)
            if guard:
                yield from _nested(self.block(_flat(first + rest), Scope(scope)))
            else:
                if (yield from _nested(self.block(_flat(first), tested.block()))):
                    ends.append(yes)
                if not nested:
                    no = scope.fork()
                    if not rest or (
                        yield from _nested(self.block(_flat(rest), no.block()))
                    ):
                        ends.append(no)
            current = nested
        if ends:
            scope.join(ends)
        return bool(ends)

    def conditions(self, node: Node, scope: Scope) -> Steps[None]:
        """
        Walks the conditions of `if`, `guard` or `while`, binding the names
        of `let x = e`, `let x` and `case` patterns in `scope`.
        """
        pending: Node | None = None
        assigned = False
        pattern: list[Node] = []
        in_case = False
        for field_name, child in _fields(node):
            if field_name == "bound_identifier":
                if pending is not None:
                    self.rebind(pending, scope)
                pending, assigned = child, False
                continue
            if field_name != "condition":
                if child.type in ("{", "else") and pending is not None:
                    self.rebind(pending, scope)
                    pending = None
                continue
            if child.type == "=":
                assigned = True
                continue
            if child.type == "case":
                in_case, pattern = True, []
                continue
            if child.type == "value_binding_pattern":
                if pending is not None:
                    self.rebind(pending, scope)
                    pending = None
                continue
            if in_case and not assigned:
                pattern.append(child)
                continue
            if pending is not None and assigned:
                found = yield from _nested(self.evaluate(child, scope))
                text = self.text(pending)
                known = None if text in self.assigned else self.known(child, scope)
                scope.bind(text, Value(found, known))
                pending, assigned = None, False
                continue
            if in_case and assigned:
                found = yield from _nested(self.evaluate(child, scope))
                yield from _nested(self.patterns(pattern, scope, found))
                in_case, assigned, pattern = False, False, []
                continue
            if pending is not None:
                self.rebind(pending, scope)
                pending = None
            if child.is_named:
                yield from _nested(self.evaluate(child, scope))
        if pending is not None:
            self.rebind(pending, scope)

    def rebind(self, name: Node, scope: Scope) -> None:
        """`if let x`: `x` keeps its type, unwrapped."""
        text = self.text(name)
        found = self.variable(text, scope)
        scope.bind(text, found if isinstance(found, Value) else UNKNOWN)

    def patterns(
        self, nodes: list[Node], scope: Scope, subject: Type | None
    ) -> Steps[None]:
        """
        A `case` pattern matched against a value of type `subject`: `.x` is
        a member of the subject's type, names after `let` and `var` are
        bound (to unknown values), other expressions are walked.
        """

        def members(children: list[Node], binds: bool) -> list[tuple[Node, bool]]:
            """Records `.x` in `children`; returns the other named children."""
            index = 0
            items: list[tuple[Node, bool]] = []
            while index < len(children):
                child = children[index]
                if (
                    child.type == "."
                    and index + 1 < len(children)
                    and children[index + 1].type == "simple_identifier"
                ):
                    self.implicit_member(child, children[index + 1], subject)
                    index += 2
                    continue
                if child.is_named:
                    items.append((child, binds))
                index += 1
            return items

        # In `if case .x = e` the pattern's parts are the statement's own
        # children; in `switch` they are in a pattern node.
        stack = list(reversed(members(nodes, False)))
        while stack:
            current, binding = stack.pop()
            kind = current.type
            if kind == "value_binding_pattern":
                continue
            if kind == "pattern" or kind == "switch_pattern":
                binds = binding or any(
                    c.type == "value_binding_pattern" for c in current.named_children
                )
                stack.extend(reversed(members(current.children, binds)))
            elif kind == "simple_identifier" and binding:
                scope.bind(self.text(current), UNKNOWN)
            elif kind in TYPE_NODES:
                self.type_of(current, scope)
            else:
                yield from _nested(self.evaluate(current, scope, subject))

    def switch(self, node: Node, scope: Scope) -> Steps[None]:
        subject_node = node.child_by_field_name("expr")
        subject = None
        if subject_node is not None:
            subject = yield from _nested(self.evaluate(subject_node, Scope(scope)))
        for entry in node.named_children:
            if entry.type != "switch_entry":
                continue
            inner = Scope(scope)
            for child in entry.named_children:
                if child.type == "switch_pattern":
                    yield from _nested(self.patterns([child], inner, subject))
                elif child.type == "statements":
                    yield from _nested(self.block(_named(child), inner))
                elif child.type not in ("default_keyword", "where_keyword"):
                    yield from _nested(self.evaluate(child, inner))

    def for_statement(self, node: Node, scope: Scope) -> Steps[None]:
        """`for x in xs`: `x` is not known."""
        inner = Scope(scope)
        inner.hide_changes(self.changed)
        for field_name, child in _fields(node):
            if field_name == "item":
                for identifier in self.bound_names(child):
                    inner.bind(self.text(identifier), UNKNOWN)
            elif child.type == "statements":
                continue
            elif child.is_named and child.type not in SKIPPED:
                if child.type in TYPE_NODES or child.type == "type_annotation":
                    continue
                yield from _nested(self.evaluate(child, Scope(scope)))
        for child in node.named_children:
            if child.type == "statements":
                yield from _nested(self.block(_named(child), inner))

    def do_statement(self, node: Node, scope: Scope) -> Steps[None]:
        for child in node.named_children:
            if child.type == "statements":
                yield from _nested(self.block(_named(child), Scope(scope)))
            elif child.type == "catch_block":
                inner = Scope(scope)
                inner.bind("error", UNKNOWN)
                for field_name, part in _fields(child):
                    if field_name == "error":
                        yield from _nested(self.patterns([part], inner, None))
                    elif part.type == "statements":
                        yield from _nested(self.block(_named(part), inner))

    def closure(self, node: Node, scope: Scope) -> Steps[None]:
        """A closure: typed parameters have their types, others none."""
        inner = Scope(scope)
        inner.hide_changes(self.changed)
        for field_name, child in _fields(node):
            if field_name == "captures":
                for item in child.named_children:
                    value = item.child_by_field_name("value")
                    name = item.child_by_field_name("name")
                    if value is not None:
                        yield from _nested(self.evaluate(value, Scope(scope)))
                    if name is not None and self.text(name) != "self":
                        inner.bind(self.text(name), UNKNOWN)
            elif field_name == "type":
                for parameters in child.named_children:
                    if parameters.type != "lambda_function_type_parameters":
                        result = _type_child(child)
                        if result is not None and parameters == result:
                            self.type_of(result, inner)
                        continue
                    for parameter in parameters.named_children:
                        name = next(
                            (
                                c
                                for f, c in _fields(parameter)
                                if f == "name" and c.type == "simple_identifier"
                            ),
                            None,
                        )
                        type_node = _type_child(parameter)
                        found = None
                        if type_node is not None:
                            found = self.type_of(type_node, inner)
                        if name is not None:
                            inner.bind(self.text(name), Value(found))
        statements = _statements(node)
        self.results.append(None)
        try:
            yield from _nested(self.block(statements, inner))
        finally:
            self.results.pop()

    # Expressions.

    def evaluate(
        self, node: Node, scope: Scope, expected: Type | None = None
    ) -> Steps[Type | None]:
        """
        Walks the expression `node`, recording sites, and returns its type.
        `expected` is the type its context gives it, against which
        implicit members (`.bits256`, `.init(…)`) are resolved.
        """
        ref = yield from _nested(self.expression(node, scope, expected))
        found = self.value_of(ref, node)
        return found.type

    def value_of(self, ref: Ref | None, node: Node) -> Value:
        """The value that `ref`, what `node` refers to, has; records a catalog name."""
        if isinstance(ref, Value):
            return ref
        if isinstance(ref, Member):
            symbol = ref.symbol
            if self.catalog.declares(symbol):
                site = self.record(symbol, node, receiver=ref.receiver)
                field = self.catalog.field_type(symbol)
                if ref.instance and self.catalog.is_field(symbol):
                    self.sites[site.site] = dataclasses.replace(
                        self.sites[site.site], syntax=Syntax.GETTER
                    )
                arguments = ref.type_arguments
                if ref.receiver is not None:
                    # A property of a value of a generic type has its type
                    # arguments, as a method does.
                    owner = self.sites[ref.receiver.site]
                    arguments = owner.type_arguments or arguments
                self.type_arguments(site, arguments)
                return Value(field, site)
        return UNKNOWN

    def expression(
        self, node: Node, scope: Scope, expected: Type | None = None
    ) -> Steps[Ref | None]:
        """What the expression `node` refers to, walked."""
        kind = node.type
        if kind in ("simple_identifier", "navigation_expression", "self_expression"):
            return (yield from _nested(self.reference(node, scope)))
        if kind == "call_expression":
            return (yield from _nested(self.call(node, scope, expected)))
        if kind == "constructor_expression":
            return (yield from _nested(self.construction(node, scope)))
        if kind == "prefix_expression":
            return (yield from _nested(self.prefix(node, scope, expected)))
        if kind == "postfix_expression":
            target = node.child_by_field_name("target")
            if target is None:
                return None
            found = yield from _nested(self.evaluate(target, scope, expected))
            operator = node.child_by_field_name("operation")
            if operator is not None and operator.type == "bang":
                return Value(found)
            return None
        if kind in ("try_expression", "await_expression"):
            inner = node.child_by_field_name("expr")
            if inner is None:
                return None
            return Value((yield from _nested(self.evaluate(inner, scope, expected))))
        if kind == "tuple_expression":
            values = [c for f, c in _fields(node) if f == "value"]
            labeled = any(f == "name" for f, _ in _fields(node))
            found = None
            for value in values:
                context = expected if len(values) == 1 else None
                found = yield from _nested(self.evaluate(value, scope, context))
            return Value(found if len(values) == 1 and not labeled else None)
        if kind == "as_expression":
            return (yield from _nested(self.cast(node, scope)))
        if kind == "check_expression":
            for child in _named(node):
                if child.type in TYPE_NODES:
                    self.type_of(child, scope)
                else:
                    yield from _nested(self.evaluate(child, scope))
            return None
        if kind == "ternary_expression":
            condition = node.child_by_field_name("condition")
            if condition is not None:
                yield from _nested(self.evaluate(condition, scope))
            types: list[Type | None] = []
            for name in ("if_true", "if_false"):
                branch = node.child_by_field_name(name)
                if branch is not None:
                    types.append(
                        (yield from _nested(self.evaluate(branch, scope, expected)))
                    )
            return Value(join_types(types[0], types[1]) if len(types) == 2 else None)
        if kind == "nil_coalescing_expression":
            value = node.child_by_field_name("value")
            fallback = node.child_by_field_name("if_nil")
            first = None
            if value is not None:
                first = yield from _nested(self.evaluate(value, scope, expected))
            second = None
            if fallback is not None:
                second = yield from _nested(
                    self.evaluate(fallback, scope, expected or first)
                )
            return Value(join_types(first, second))
        if kind in ("equality_expression", "infix_expression"):
            operator = node.child_by_field_name("op")
            if operator is not None and self.text(operator) in EQUALITY:
                yield from _nested(self.compared(node, scope))
                return None
        if kind == "assignment":
            yield from _nested(self.assignment(node, scope))
            return None
        if kind == "lambda_literal":
            yield from _nested(self.closure(node, scope))
            return None
        if kind == "array_literal":
            for child in _named(node):
                yield from _nested(self.evaluate(child, scope, expected))
            return None
        if kind in ("if_statement", "switch_statement", "do_statement"):
            yield from _nested(self.statement(node, scope))
            return None
        if kind in TYPE_NODES:
            found = self.type_of(node, scope)
            return TypeName(found) if found is not None else None
        if kind in STATEMENT_TYPES:
            yield from _nested(self.statement(node, scope))
            return None
        if kind == "key_path_expression":
            return None
        for child in self.operands(node):
            if child.type in TYPE_NODES:
                self.type_of(child, scope)
            elif child.type == "statements":
                yield from _nested(self.block(_named(child), Scope(scope)))
            else:
                yield from _nested(self.evaluate(child, scope))
        return None

    def operands(self, node: Node) -> list[Node]:
        """
        The parts of an expression to walk; the operands of a chain of the
        same binary operator (`a + b + c`), left to right.
        """
        if node.child_by_field_name("lhs") is None:
            return _named(node)
        found: list[Node] = []
        stack = [node]
        while stack:
            current = stack.pop()
            if current.type == node.type and current.child_by_field_name("lhs"):
                stack.extend(reversed(_named(current)))
            else:
                found.append(current)
        return found

    def compared(self, node: Node, scope: Scope) -> Steps[None]:
        """`a == b`: an implicit member on one side has the other side's type."""
        left = node.child_by_field_name("lhs")
        right = node.child_by_field_name("rhs")
        if left is None or right is None:
            return
        if _implicit(left) and not _implicit(right):
            found = yield from _nested(self.evaluate(right, scope))
            yield from _nested(self.evaluate(left, scope, found))
        else:
            found = yield from _nested(self.evaluate(left, scope))
            yield from _nested(self.evaluate(right, scope, found))

    def assignment(self, node: Node, scope: Scope) -> Steps[None]:
        """
        `x = e`, `p.f = e`, `x += e`: a catalog field that is written is a
        site with the written value as argument 1.
        """
        target = node.child_by_field_name("target")
        result = node.child_by_field_name("result")
        operator = node.child_by_field_name("operator")
        inner = next(iter(_named(target)), None)
        site = None
        written: Type | None = None
        if inner is not None:
            ref: Ref | None
            if inner.type == "navigation_expression":
                ref = yield from _nested(self.reference(inner, scope))
            else:
                ref = yield from _nested(self.expression(inner, scope))
            if isinstance(ref, Member) and self.catalog.declares(ref.symbol):
                site = self.record(ref.symbol, inner, receiver=ref.receiver)
                written = self.catalog.field_type(ref.symbol)
            elif isinstance(ref, Value):
                written = ref.type
        if result is not None:
            yield from _nested(self.evaluate(result, scope, written))
            if inner and inner.type == "simple_identifier":
                name = self.text(inner)
                simple = operator and operator.type == "=" and name not in self.assigned
                scope.assign(name, self.known(result, scope) if simple else None)
            if site is not None and operator is not None and operator.type == "=":
                self.arguments(site, [self.known(result, scope)], syntax=Syntax.WRITE)

    def prefix(
        self, node: Node, scope: Scope, expected: Type | None
    ) -> Steps[Ref | None]:
        """`.member` (an implicit member of the expected type), `-1`, `&x`, `!x`."""
        operator = node.child_by_field_name("operation")
        target = node.child_by_field_name("target")
        if target is None:
            return None
        if operator is not None and operator.type == ".":
            if target.type == "simple_identifier":
                found = self.implicit(target, expected)
                return found
            return None
        yield from _nested(self.evaluate(target, scope))
        return None

    def implicit(self, name: Node, expected: Type | None) -> Ref | None:
        """`.name` in a context of type `expected`, not yet recorded."""
        if expected is None:
            return None
        text = self.text(name)
        if text == "init":
            return TypeName(expected)
        found = self.member_of(expected, text)
        if isinstance(found, Symbol):
            if self.catalog.is_type(found):
                return TypeName(found)
            return Member(found)
        return found

    def implicit_member(self, dot: Node, name: Node, subject: Type | None) -> None:
        """Records `.name` in a pattern matched against a value of type `subject`."""
        found = self.implicit(name, subject)
        if isinstance(found, Member) and self.catalog.declares(found.symbol):
            self.record(found.symbol, dot, name)

    def cast(self, node: Node, scope: Scope) -> Steps[Ref | None]:
        """
        `e as T`, `e as! T`, `e as? T`: of type `T` if it is a catalog type
        (a type reference) or a type of the file, else `e`'s type for `as`
        and unknown for the others.
        """
        value = node.child_by_field_name("expr")
        operator = next(
            (c for c in node.named_children if c.type == "as_operator"), None
        )
        type_node = _type_child(node)
        found = None
        if value is not None:
            found = yield from _nested(self.evaluate(value, scope))
        target = self.type_of(type_node, scope) if type_node is not None else None
        if target is not None:
            return Value(target)
        if operator is not None and operator.text == b"as":
            return Value(found)
        return None

    # Names and members.

    def reference(self, node: Node, scope: Scope) -> Steps[Ref | None]:
        """
        What a name or a chain of members (`a.b.c`) refers to: a value, a
        type, a module or a catalog name not yet recorded. The names and
        members along the chain are recorded as they are passed.
        """
        chain: list[Node] = []
        current = node
        while current.type == "navigation_expression":
            chain.append(current)
            owner = current.child_by_field_name("target")
            if owner is None:
                return None
            current = owner
        ref: Ref | None
        if current.type == "simple_identifier":
            ref = self.first_name(self.text(current), scope)
        elif current.type == "self_expression":
            ref = self.self_value(scope)
        elif current.type == "user_type":
            found, _ = self.generic_type(current, scope)
            ref = TypeName(found) if found is not None else None
        else:
            ref = yield from _nested(self.expression(current, scope))
        previous = current
        for access in reversed(chain):
            name = _suffix(access)
            if name is None:
                return None
            ref = self.member_ref(ref, self.text(name), previous, access)
            previous = access
        return ref

    def self_value(self, scope: Scope) -> Value:
        """`self`: a value of the type whose body is being walked."""
        current: Scope | None = scope
        while current is not None:
            cls = self.type_scopes.get(id(current))
            if cls is not None:
                return Value(cls)
            current = current.parent
        return UNKNOWN

    def first_name(self, name: str, scope: Scope) -> Ref | None:
        """
        A name in an expression: a local, a member of an enclosing type, a
        type, an imported module, or else a catalog name of the imported
        modules.
        """
        found = self.variable(name, scope)
        if found is not None:
            return found
        if name == "Self":
            # The enclosing type, as in a type (`Self.algorithm`).
            found_type = self.self_value(scope).type
            if isinstance(found_type, SwiftType) and found_type.extended is not None:
                found_type = found_type.extended
            if found_type is not None:
                return TypeName(found_type)
        if name in self.names.modules:
            return ModuleName(name)
        symbol = self.names.symbol(name)
        if self.catalog.is_type(symbol):
            return TypeName(symbol)
        return Member(symbol)

    def variable(self, name: str, scope: Scope) -> Ref | None:
        """
        What `name` is bound to seen from `scope`, searched as Swift does:
        from the innermost scope outwards, where a type's scope also holds
        the members it inherits.
        """
        current: Scope | None = scope
        while current is not None:
            binding = current.get(name)
            if isinstance(binding, (Value, LocalFunction)):
                return binding
            type_binding = current.get(TYPE + name)
            if isinstance(type_binding, (LocalType, Symbol)):
                return TypeName(type_binding)
            cls = self.type_scopes.get(id(current))
            if cls is not None:
                found = self.member_of(cls, name)
                if isinstance(found, Symbol):
                    if self.catalog.is_type(found):
                        return TypeName(found)
                    return Member(found)
                if found is not None:
                    return found
            current = current.parent
        return None

    def member_ref(
        self, ref: Ref | None, name: str, owner: Node, node: Node
    ) -> Ref | None:
        """`x.name`, where `x` (`owner`) refers to `ref` and `node` is the whole."""
        if isinstance(ref, ModuleName):
            symbol = Symbol(name, frozenset({ref.name}))
            return TypeName(symbol) if self.catalog.is_type(symbol) else Member(symbol)
        if isinstance(ref, TypeName):
            found_type = ref.type
            if name == "self":
                if isinstance(found_type, Symbol) and self.catalog.is_type(found_type):
                    site = self.record(found_type, owner)
                    self.values[_key(node)] = site
                return Value(found_type, None)
            if name in METATYPE:
                return ref
            nested = self.nested_type(found_type, name)
            if nested is not None:
                return TypeName(nested)
            found = self.member_of(found_type, name)
            if isinstance(found, Symbol):
                return Member(found)
            return self.local_value(found, node)
        if isinstance(ref, Member):
            ref = self.value_of(ref, owner)
        if isinstance(ref, Value):
            found = self.member_of(ref.type, name)
            if isinstance(found, Symbol):
                if self.catalog.is_type(found):
                    return TypeName(found)
                known = ref.known or self.values.get(_key(owner))
                receiver = known if isinstance(known, SiteValue) else None
                declared = ref.type_arguments if isinstance(ref, GenericValue) else ()
                return Member(found, receiver, instance=True, type_arguments=declared)
            return self.local_value(found, node)
        return None

    def local_value(self, found: Ref | None, node: Node) -> Ref | None:
        """A member of the file's types; `node` has its value if it is a constant."""
        if isinstance(found, Value) and found.known is not None:
            self.values[_key(node)] = found.known
        return found

    def nested_type(self, owner: Type, name: str) -> Type | None:
        """The type `name` nested in `owner`, if it is one."""
        if isinstance(owner, SwiftType):
            nested = owner.types.get(name)
            if nested is not None:
                return nested
            owner_symbol = owner.extended
            if owner_symbol is None:
                return None
            owner = owner_symbol
        if isinstance(owner, Symbol):
            ext = self.extensions.get(owner.name)
            if ext is not None and name in ext.types:
                return ext.types[name]
            member = self.catalog_member(owner, name)
            if member is not None and self.catalog.is_type(member):
                return member
        return None

    def catalog_member(self, owner: Symbol, name: str) -> Symbol | None:
        """
        The catalog member `name` of `owner`, also one that an imported
        module adds to it (an extension in another module).
        """
        found = find_member(self.catalog, owner, name, SEPARATOR)
        if found is not None:
            return found
        wider = Symbol(owner.name, self.names.modules)
        if wider != owner:
            return find_member(self.catalog, wider, name, SEPARATOR)
        return None

    def member_of(
        self, owner: Type | None, name: str
    ) -> Symbol | LocalFunction | Value | None:
        """
        The member `name` of a value of type `owner`: a member of a type or
        extension of the file, or a catalog member (also inherited),
        searching bases breadth-first.
        """
        queue: list[Type | None] = [owner]
        seen: set[int] = set()
        while queue:
            current = queue.pop(0)
            if current is None or id(current) in seen:
                continue
            seen.add(id(current))
            if isinstance(current, Symbol):
                ext = self.extensions.get(current.name)
                if ext is not None and ext is not owner:
                    local = self.local_member(ext, name)
                    if local is not None:
                        return local
                found = self.catalog_member(current, name)
                if found is not None:
                    return found
                continue
            local = self.local_member(current, name)
            if local is not None:
                return local
            queue.extend(current.embedded)
        return None

    def local_member(self, cls: LocalType, name: str) -> LocalFunction | Value | None:
        if name in cls.methods:
            return cls.methods[name]
        if name in cls.fields:
            if isinstance(cls, SwiftType):
                return self.generic_value(
                    cls.fields[name],
                    cls.constants.get(name),
                    cls.arguments.get(name, ()),
                )
            return Value(cls.fields[name])
        return None

    # Calls.

    def call(
        self, node: Node, scope: Scope, expected: Type | None
    ) -> Steps[Ref | None]:
        """A call; returns its result."""
        children = _named(node)
        if not children:
            return None
        callee_node = children[0]
        suffix = next((c for c in children[1:] if c.type == "call_suffix"), None)
        if suffix is not None and _subscript(suffix):
            yield from _nested(self.evaluate(callee_node, scope))
            yield from _nested(self.walk_arguments(suffix, scope, None))
            return None
        callee = yield from _nested(self.callee(callee_node, scope, expected))
        return (
            yield from _nested(self.invoke(node, callee_node, callee, suffix, scope))
        )

    def construction(self, node: Node, scope: Scope) -> Steps[Ref | None]:
        """`HMAC<SHA256>(key: k)`, `[UInt8](repeating: 0, count: n)`."""
        type_node = node.child_by_field_name("constructed_type")
        suffix = next(
            (c for c in node.named_children if c.type == "constructor_suffix"), None
        )
        callee = Callee(None)
        if type_node is not None:
            if type_node.type == "user_type":
                found, arguments = self.generic_type(type_node, scope)
                callee = Callee(
                    TypeName(found) if found is not None else None, arguments, True
                )
            else:
                self.type_of(type_node, scope)
        callee_node = type_node if type_node is not None else node
        return (
            yield from _nested(self.invoke(node, callee_node, callee, suffix, scope))
        )

    def callee(self, node: Node, scope: Scope, expected: Type | None) -> Steps[Callee]:
        """What the callee expression `node` calls, its last member not yet recorded."""
        if node.type == "navigation_expression":
            owner = node.child_by_field_name("target")
            name = _suffix(node)
            if owner is None or name is None:
                return Callee(None)
            arguments: tuple[SiteValue | None, ...] = ()
            if owner.type == "user_type":
                found, arguments = self.generic_type(owner, scope)
                ref: Ref | None = TypeName(found) if found is not None else None
            else:
                ref = yield from _nested(self.reference(owner, scope))
            text = self.text(name)
            if text == "init" and isinstance(ref, TypeName):
                return Callee(ref, arguments, True)
            return Callee(self.member_ref(ref, text, owner, node), arguments)
        if node.type == "prefix_expression":
            operator = node.child_by_field_name("operation")
            target = node.child_by_field_name("target")
            if (
                operator is not None
                and operator.type == "."
                and target is not None
                and target.type == "simple_identifier"
            ):
                found_ref = self.implicit(target, expected)
                return Callee(found_ref, (), self.text(target) == "init")
        if node.type == "simple_identifier":
            return Callee(self.first_name(self.text(node), scope))
        if node.type == "user_type":
            found, arguments = self.generic_type(node, scope)
            return Callee(
                TypeName(found) if found is not None else None, arguments, True
            )
        found_type = yield from _nested(self.evaluate(node, scope))
        return Callee(Value(found_type))

    def invoke(
        self,
        node: Node,
        callee_node: Node,
        callee: Callee,
        suffix: Node | None,
        scope: Scope,
    ) -> Steps[Ref | None]:
        """Records a call of `callee` and walks its arguments; returns its result."""
        target = callee.target
        site = None
        symbol: Symbol | None = None
        result: Type | None = None
        if isinstance(target, TypeName):
            if isinstance(target.type, Symbol) and self.catalog.is_type(target.type):
                symbol = target.type
                site = self.record(symbol, callee_node, key=node)
                self.construct(site)
            result = target.type
        elif isinstance(target, Member) and self.catalog.declares(target.symbol):
            symbol = target.symbol
            site = self.record(symbol, callee_node, receiver=target.receiver, key=node)
        if site is not None:
            self.calls.add(site.site)
            arguments = callee.type_arguments
            receiver = target.receiver if isinstance(target, Member) else None
            if not arguments and receiver is not None:
                # A method of a value that a call with type arguments
                # made has them: `h.update` on `HMAC<SHA256>(key: k)`.
                arguments = self.sites[receiver.site].type_arguments
            if not arguments and isinstance(target, Member):
                # Or those of the value's declared type.
                arguments = target.type_arguments
            self.type_arguments(site, arguments)
        values: list[Argument | None] = []
        if suffix is not None:
            values = yield from _nested(self.walk_arguments(suffix, scope, symbol))
        if site is not None:
            self.arguments(site, list(values))
        if isinstance(target, Member) and symbol is not None:
            results = self.catalog.returns(symbol, [self.hint(v) for v in values])
            result = results[0] if results else None
        elif isinstance(target, LocalFunction):
            if target.literal and not values:
                self.values[_key(node)] = target.literal
            result = target.returns[0] if target.returns else None
        elif site is None and self.conversion(callee_node, target, suffix):
            # A conversion carries a literal or a library constant
            # (`CCAlgorithm(kCCAlgorithmAES)`), not a call's result:
            # `Data(SHA256.hash(…))` is bytes, no use of SHA-256.
            value = values[0] if values else None
            if value is not None and self.constant_value(value):
                self.values[_key(node)] = value
        return Value(result)

    def constant_value(self, value: Argument) -> bool:
        """Whether `value` is a literal, a library constant or a set of them."""
        if isinstance(value, Literal):
            return True
        if isinstance(value, SiteValue):
            return value.site not in self.calls
        if isinstance(value, ArrayValue):
            return all(
                item is not None and self.constant_value(item) for item in value.items
            )
        return False

    def conversion(self, callee: Node, target: Ref | None, suffix: Node | None) -> bool:
        """
        Whether a call is a conversion, which keeps its argument's value:
        a type that no catalog lists, called with one unlabeled argument
        (`CCAlgorithm(kCCAlgorithmAES)`, `UInt32(kCCEncrypt)`).
        """
        if suffix is None or not (isinstance(target, Member) or target is None):
            return False
        name = self.text(callee).split(".")[-1].split("<")[0]
        if not name[:1].isupper():
            return False
        arguments = [
            argument
            for child in suffix.named_children
            if child.type == "value_arguments"
            for argument in child.named_children
            if argument.type == "value_argument"
        ]
        closures = [c for c in suffix.named_children if c.type == "lambda_literal"]
        return (
            len(arguments) == 1
            and not closures
            and arguments[0].child_by_field_name("name") is None
        )

    def walk_arguments(
        self, suffix: Node, scope: Scope, callee: Symbol | None
    ) -> Steps[list[Argument | None]]:
        """
        Walks the arguments of a call and returns their known values by
        position: an argument whose label is one of the callee's parameter
        names takes that parameter's position, others their written one.
        Trailing closures follow the arguments.
        """
        parameters = self.catalog.parameters(callee) if callee is not None else ()
        values: list[Argument | None] = []
        written = 0
        for child in suffix.named_children:
            arguments: list[tuple[Node | None, Node]] = []
            if child.type == "value_arguments":
                for argument in child.named_children:
                    if argument.type != "value_argument":
                        continue
                    label = argument.child_by_field_name("name")
                    value = argument.child_by_field_name("value")
                    if value is not None:
                        arguments.append((label, value))
            elif child.type == "lambda_literal":
                arguments.append((None, child))
            else:
                continue
            for label, value in arguments:
                written += 1
                position = written
                if label is not None:
                    text = self.text(label)
                    if text in parameters:
                        position = parameters.index(text) + 1
                expected = None
                if callee is not None:
                    expected = self.catalog.parameter_type(callee, position)
                yield from _nested(self.evaluate(value, Scope(scope), expected))
                known = self.known(value, scope)
                values += [None] * (position - len(values))
                if values[position - 1] is None:
                    values[position - 1] = known
        return values

    # Types.

    def simple_type(self, name: str, scope: Scope) -> Type | None:
        """
        The type a simple name names: a generic parameter or a type of the
        file (innermost first), a type nested in an enclosing type, else
        a catalog type of the imported modules.
        """
        current: Scope | None = scope
        while current is not None:
            binding = current.get(TYPE + name)
            if isinstance(binding, (LocalType, Symbol)):
                return binding
            cls = self.type_scopes.get(id(current))
            if cls is not None:
                for base in cls.embedded:
                    if isinstance(base, Symbol):
                        nested = self.nested_type(base, name)
                        if nested is not None:
                            return nested
            current = current.parent
        if name == "Self":
            found = self.self_value(scope).type
            if isinstance(found, SwiftType) and found.extended is not None:
                return found.extended
            return found
        symbol = self.names.symbol(name)
        return symbol if self.catalog.is_type(symbol) else None

    def generic_type(
        self, node: Node, scope: Scope, record: bool = True
    ) -> tuple[Type | None, tuple[SiteValue | None, ...]]:
        """
        The type a type name (`HMAC<SHA256>`, `AES.GCM`) names, not
        recorded, and the values of its last type arguments, which its
        nested types share (`HMAC<SHA256>.MAC`): the type reference sites
        of the catalog types they name, which are recorded with `record`.
        """
        found: Type | None = None
        arguments: tuple[SiteValue | None, ...] = ()
        first = True
        module: str | None = None
        for child in node.named_children:
            if child.type == "type_arguments":
                values: list[SiteValue | None] = []
                for argument in child.named_children:
                    if argument.type not in TYPE_NODES:
                        continue
                    argument_type = self.type_of(argument, scope, record)
                    value = self.values.get(_key(argument))
                    if isinstance(argument_type, Symbol) and isinstance(
                        value, SiteValue
                    ):
                        values.append(value)
                    else:
                        values.append(None)
                arguments = tuple(values)
                continue
            if child.type != "type_identifier":
                continue
            name = self.text(child)
            if first:
                first = False
                found = self.simple_type(name, scope)
                if found is None and name in self.names.modules:
                    binding = scope.lookup(TYPE + name)
                    if binding is None:
                        module = name
                continue
            if module is not None:
                symbol = Symbol(name, frozenset({module}))
                found = symbol if self.catalog.is_type(symbol) else None
                module = None
            elif name in METATYPE:
                continue
            elif found is not None:
                found = self.nested_type(found, name)
            if found is None:
                return None, ()
        if module is not None:
            return None, ()
        return found, arguments

    def type_of(self, node: Node, scope: Scope, record: bool = True) -> Type | None:
        """
        The type that the type `node` names; None for collections,
        functions, tuples and types no catalog lists. With `record`, each
        catalog type it names is recorded as a type reference: `[String:
        SymmetricKey]` names `SymmetricKey`.
        """
        kind = node.type
        if kind == "user_type":
            found, arguments = self.generic_type(node, scope, record)
            if record and isinstance(found, Symbol) and self.catalog.is_type(found):
                end = _last_type_identifier(node, self.text)
                site = self.record(found, node, end, key=node)
                self.type_arguments(site, arguments)
            return found
        if kind == "type_identifier":
            found = self.simple_type(self.text(node), scope)
            if record and isinstance(found, Symbol):
                self.record(found, node)
            return found
        if kind in (
            "optional_type",
            "implicitly_unwrapped_type",
            "opaque_type",
            "existential_type",
        ):
            inner = _type_child(node) or next(iter(node.named_children), None)
            return self.type_of(inner, scope, record) if inner is not None else None
        if kind == "metatype":
            inner = _type_child(node)
            return self.type_of(inner, scope, record) if inner is not None else None
        for child in node.named_children:
            if child.type in TYPE_NODES or child.type in (
                "tuple_type_item",
                "type_arguments",
            ):
                self.type_of(child, scope, record)
        return None

    # Values.

    def known(self, node: Node, scope: Scope, depth: int = 0) -> Argument | None:
        """
        The value of the expression `node`, already walked, if it is known:
        a literal, a site's value, a constant, a local with a known value
        on this path, a set of flags, or a dictionary keyed by
        catalog constants.
        """
        node = self.unwrap(node)
        found = self.values.get(_key(node))
        if found is not None:
            return found
        literal = self.literal(node)
        if literal is not None:
            return literal
        kind = node.type
        if kind == "simple_identifier":
            ref = self.variable(self.text(node), scope)
            return ref.known if isinstance(ref, Value) else None
        if depth >= MAX_DEPTH:
            return None
        if kind in ("multiplicative_expression", "additive_expression"):
            left = node.child_by_field_name("lhs")
            right = node.child_by_field_name("rhs")
            op = next((c.type for c in node.children if not c.is_named), "")
            if left and right:
                return arithmetic(
                    self.known(left, scope, depth + 1),
                    op,
                    self.known(right, scope, depth + 1),
                    2147483647,
                )
        if kind == "ternary_expression":
            yes = node.child_by_field_name("if_true")
            no = node.child_by_field_name("if_false")
            if yes and no:
                value = self.known(yes, scope, depth + 1)
                return value if value == self.known(no, scope, depth + 1) else None
        if kind == "line_string_literal":
            text = ""
            for part in _named(node):
                if part.type == "line_str_text":
                    text += self.text(part)
                elif part.type == "interpolated_expression" and (
                    inner := part.child_by_field_name("value")
                ):
                    found = self.known(inner, scope, depth + 1)
                    if not isinstance(found, Literal):
                        return None
                    text += str(found.value)
                else:
                    return None
            return Literal(text) if len(text) <= MAX_LITERAL else None
        if kind == "bitwise_operation":
            operator = node.child_by_field_name("op")
            if operator is None or operator.type != "|":
                return None
            operands = self.operands(node)
            items = [self.known(o, scope, depth + 1) for o in operands]
            return ArrayValue(tuple(items)) if len(items) <= MAX_ITEMS else None
        if kind == "array_literal":
            elements = _named(node)
            if len(elements) > MAX_ITEMS:
                return None
            return ArrayValue(tuple(self.known(e, scope, depth + 1) for e in elements))
        if kind == "dictionary_literal":
            return self.dictionary(node, scope, depth)
        return None

    def dictionary(self, node: Node, scope: Scope, depth: int) -> ObjectValue | None:
        """
        A dictionary literal keyed by catalog constants
        (`[kSecAttrKeyType: kSecAttrKeyTypeRSA]`): each such key by its
        name, with its value's known value. Other keys are left out.
        """
        properties: list[tuple[str, Argument | None]] = []
        key: Node | None = None
        for field_name, child in _fields(node):
            if field_name == "key":
                key = child
            elif field_name == "value" and key is not None:
                site = self.values.get(_key(self.unwrap(key)))
                if isinstance(site, SiteValue):
                    name = self.sites[site.site].target.name
                    properties.append((name, self.known(child, scope, depth + 1)))
                key = None
        if not properties or len(properties) > MAX_PROPERTIES:
            return None
        return ObjectValue(tuple(properties))

    def unwrap(self, node: Node) -> Node:
        """
        `node` without parentheses, `try`, `await`, casts and `!`, which
        keep its value.
        """
        while True:
            kind = node.type
            inner: Node | None = None
            if kind in ("try_expression", "await_expression", "as_expression"):
                inner = node.child_by_field_name("expr")
            elif kind == "tuple_expression":
                values = [c for f, c in _fields(node) if f == "value"]
                if len(values) == 1 and not any(f == "name" for f, _ in _fields(node)):
                    inner = values[0]
            elif kind == "postfix_expression":
                operator = node.child_by_field_name("operation")
                if operator is not None and operator.type == "bang":
                    inner = node.child_by_field_name("target")
            if inner is None:
                return node
            node = inner

    def literal(self, node: Node) -> Literal | None:
        """The value of a string or integer literal, also a negative integer."""
        kind = node.type
        if kind in STRINGS:
            value = string_value(self.text(node))
            return None if value is None else Literal(value)
        if kind in INTEGERS:
            number = integer_value(self.text(node))
            return None if number is None else Literal(number)
        if kind == "prefix_expression":
            operator = node.child_by_field_name("operation")
            target = node.child_by_field_name("target")
            if (
                operator is not None
                and operator.type == "-"
                and target is not None
                and target.type in INTEGERS
            ):
                number = integer_value(self.text(target))
                return None if number is None else Literal(-number)
        return None


# Statements that are not expressions.
STATEMENT_TYPES = frozenset(
    {
        "property_declaration",
        "function_declaration",
        "class_declaration",
        "protocol_declaration",
        "typealias_declaration",
        "if_statement",
        "guard_statement",
        "switch_statement",
        "for_statement",
        "while_statement",
        "repeat_while_statement",
        "do_statement",
        "control_transfer_statement",
        "labeled_statement",
        "statements",
    }
)


def _flat(nodes: list[Node]) -> list[Node]:
    """The statements of `statements` nodes."""
    found: list[Node] = []
    for node in nodes:
        found.extend(_named(node) if node.type == "statements" else [node])
    return found


def _implicit(node: Node) -> bool:
    """Whether `node` is an implicit member, `.x`, or a call of one."""
    if node.type == "call_expression":
        callee = next(iter(node.named_children), None)
        return callee is not None and _implicit(callee)
    operator = node.child_by_field_name("operation")
    return (
        node.type == "prefix_expression"
        and operator is not None
        and operator.type == "."
    )


def _subscript(suffix: Node) -> bool:
    """Whether a call suffix is a subscript, `x[i]`."""
    arguments = next(
        (c for c in suffix.named_children if c.type == "value_arguments"), None
    )
    return (
        arguments is not None
        and arguments.children[:1] != []
        and (arguments.children[0].type == "[")
    )


def _last_type_identifier(node: Node, text: Callable[[Node], str]) -> Node:
    """
    The last name of a type name that is part of the type: `SHA256` in
    `SHA256.Type`.
    """
    last = node
    for child in node.named_children:
        if child.type == "type_identifier" and text(child) not in METATYPE:
            last = child
        elif child.type == "type_arguments":
            last = child
    return last
