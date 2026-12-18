"""
The Java walker tracks local values in lexical scopes and records a
usage site for each expression or type that names a catalog symbol.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Generator
from dataclasses import dataclass, field

import tree_sitter

from cryptogrep.treesitter import Steps, node_text, run_statements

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
    join_bindings,
    join_types,
)
from .literals import char_value, integer_value, string_value
from .names import SEPARATOR, Names

# Type names live apart from variable names in a scope: `#Cipher`.
TYPE = "#"
NodeKey = tuple[int, int]

# Declarations of types.
TYPE_DECLARATIONS = frozenset(
    {
        "class_declaration",
        "interface_declaration",
        "enum_declaration",
        "record_declaration",
        "annotation_type_declaration",
    }
)
INTEGERS = frozenset(
    {
        "decimal_integer_literal",
        "hex_integer_literal",
        "octal_integer_literal",
        "binary_integer_literal",
    }
)
# Nodes that are never walked: comments, annotations (their arguments name
# no use), and modifiers, which hold annotations.
SKIPPED = frozenset(
    {
        "line_comment",
        "block_comment",
        "annotation",
        "marker_annotation",
        "modifiers",
    }
)
# Nodes that name a type.
TYPE_NODES = frozenset(
    {
        "type_identifier",
        "scoped_type_identifier",
        "generic_type",
        "array_type",
        "integral_type",
        "floating_point_type",
        "boolean_type",
        "void_type",
        "annotated_type",
    }
)
# Statements in expressions (lambda and switch bodies).
STATEMENTS = frozenset(
    {
        "block",
        "expression_statement",
        "local_variable_declaration",
        "throw_statement",
        "return_statement",
        "yield_statement",
        "if_statement",
        "while_statement",
        "for_statement",
        "enhanced_for_statement",
        "do_statement",
        "try_statement",
        "try_with_resources_statement",
        "synchronized_statement",
        "labeled_statement",
        "break_statement",
        "continue_statement",
        "assert_statement",
        "explicit_constructor_invocation",
        "local_class_declaration",
        *TYPE_DECLARATIONS,
    }
)


@dataclass(eq=False)
class JavaClass(LocalType):
    """
    A class, interface, enum or record of the scanned file, or an anonymous
    class: its nested types, the values of its constant fields, the scope
    of its body, its superclass (`super(...)` constructs it), its
    declaration (None for an anonymous class) and its body.
    """

    types: dict[str, JavaClass] = field(default_factory=dict)
    constants: dict[str, Argument] = field(default_factory=dict)
    scope: Scope = field(default_factory=Scope)
    superclass: Type | None = None
    node: tree_sitter.Node | None = None
    body: tree_sitter.Node | None = None


@dataclass(frozen=True)
class Package:
    """A name that is a package prefix: `java.security` in a dotted name."""

    name: str


@dataclass(frozen=True)
class Char:
    """A char literal joined with `+`: a character once a string joins it."""

    character: str


@dataclass(frozen=True)
class TypeName:
    """A name that names a type, as the qualifier of a static member."""

    type: Type | None


# What a name in an expression refers to.
Ref = Value | TypeName | Package
# A generator that evaluates an expression: it yields subexpressions and
# receives their types.
Expression = Generator[tree_sitter.Node, Type | None, Type | None]
Resolving = Generator[tree_sitter.Node, Type | None, Ref]


def _key(node: tree_sitter.Node) -> NodeKey:
    return (node.start_byte, node.end_byte)


def _named(node: tree_sitter.Node | None) -> list[tree_sitter.Node]:
    if node is None:
        return []
    return [child for child in node.named_children if child.type not in SKIPPED]


def _members(body: tree_sitter.Node | None) -> list[tree_sitter.Node]:
    """The members of a class, interface or enum body."""
    members: list[tree_sitter.Node] = []
    for child in _named(body):
        if child.type == "enum_body_declarations":
            members.extend(_named(child))
        else:
            members.append(child)
    return members


def _modifiers(node: tree_sitter.Node) -> set[str]:
    """The modifiers of a declaration: `public`, `static`, `final`, …"""
    found: set[str] = set()
    for modifiers in node.children:
        if modifiers.type == "modifiers":
            for modifier in modifiers.children:
                found.update(token.type for token in modifier.children)
                found.add(modifier.type)
    return found


def _merge(a: Binding, b: Binding) -> Binding:
    """Preserve binding identity only when both paths kept the same assignment.

    A finally block applies only the writes on its completing paths. Even two
    unknown values can come from different assignments.
    """
    if a is not b and isinstance(a, Value) and a == b:
        return dataclasses.replace(a)
    return join_bindings(a, b)


def assigned_in(node: tree_sitter.Node) -> frozenset[str]:
    """
    The names that code under `node` assigns to or updates (`x = …`,
    `x += …`, `x++`), lambdas and local and anonymous classes included.
    """
    names: set[str] = set()
    stack = [node]
    while stack:
        current = stack.pop()
        target: tree_sitter.Node | None = None
        if current.type == "assignment_expression":
            target = current.child_by_field_name("left")
        elif current.type == "update_expression":
            target = next(iter(current.named_children), None)
        while target and target.type == "parenthesized_expression":
            target = next(iter(_named(target)), None)
        if target is not None and target.type == "identifier":
            names.add(target.text.decode("utf-8") if target.text else "")
        stack.extend(current.named_children)
    return frozenset(names)


class Primitive(Value):
    """A local or parameter with a declared primitive type cannot need unboxing."""


class Reference(Value):
    """A local or parameter declared with a reference type."""


def _primitive(node: tree_sitter.Node | None) -> bool:
    return node is not None and node.type in (
        "integral_type",
        "floating_point_type",
        "boolean_type",
    )


@dataclass
class Cleanup:
    """One input per exit destination, restricted to names visible in finally."""

    start: int
    scope: Scope
    paths: dict[int, Scope] = field(default_factory=dict)

    def save(
        self, scope: Scope, target: int = -1, *, writes: frozenset[str] = frozenset()
    ) -> None:
        if target >= self.start:
            return
        visible = scope.enclosing(self.scope)
        assert visible is not None
        existing = self.paths.get(target)
        if existing is None:
            self.paths[target] = existing = visible.fork()
        else:
            existing.join([existing, visible])
        # An expression can fail between any two of its writes. Losing
        # precision here must not change its ordinary continuation.
        existing.invalidate(writes)

    def propagate(self, outer: Cleanup | None, *, may_throw: bool = False) -> None:
        if outer:
            for target, path in self.paths.items():
                outer.save(path, target)
                if may_throw and target != -1:
                    outer.save(path)


def _exit_target(node: tree_sitter.Node, yield_target: int) -> int | None:
    """Find the enclosing construct. Named breaks have their own exit lists."""
    if node.type == "yield_statement":
        return yield_target
    if node.type in ("return_statement", "throw_statement"):
        return -1
    if node.type not in ("break_statement", "continue_statement"):
        return None
    label = next(iter(_named(node)), None)
    if label and node.type == "break_statement":
        return None
    parent = node.parent
    while parent:
        if _is_destination(parent, node.type, label):
            return parent.start_byte
        parent = parent.parent
    return None


def _is_destination(
    node: tree_sitter.Node, kind: str, label: tree_sitter.Node | None
) -> bool:
    if label:
        if node.type != "labeled_statement":
            return False
        parts = _named(node)
        return bool(parts) and parts[0].text == label.text
    if kind == "continue_statement" and node.type in (
        "switch_expression",
        "switch_statement",
    ):
        return False
    return node.type in LOOPS


def _assigned_value(node: tree_sitter.Node) -> tree_sitter.Node | None:
    """Only a simple assignment to a name can be checked from the RHS alone."""
    left = node.child_by_field_name("left")
    op = node.child_by_field_name("operator")
    if left and left.type == "identifier" and op and op.type == "=":
        return node.child_by_field_name("right")
    return None


def _simple_operations(node: tree_sitter.Node) -> bool:
    """Operations safe when all operands are primitive or string literals."""
    if node.type in ("parenthesized_expression", "ternary_expression"):
        return True
    if node.type not in ("binary_expression", "unary_expression"):
        return False
    operator = node.child_by_field_name("operator")
    return operator is not None and operator.type in {
        "+",
        "-",
        "*",
        "~",
        "!",
        "<<",
        ">>",
        ">>>",
        "&",
        "|",
        "^",
        "==",
        "!=",
        "<",
        ">",
        "<=",
        ">=",
        "&&",
        "||",
    }


class Walker:
    """
    Walks one Java file. The types a file declares, with their members, are
    known before any body is walked, since Java code can use them before
    their declarations.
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
        self.labels: dict[str, list[Scope]] = {}
        self.abrupt: Cleanup | None = None
        self.yield_target = -1
        # The known value of each walked expression: a site's value, or a
        # constant field's literal.
        self.values: dict[NodeKey, Argument] = {}
        # The classes whose bodies are being walked, innermost last.
        self.classes: list[JavaClass] = []
        # Each class by the scope of its body.
        self.class_scopes: dict[int, JavaClass] = {}
        # Initialisers of constant fields walked before the class body.
        self.walked: set[NodeKey] = set()

    def text(self, node: tree_sitter.Node) -> str:
        return node_text(self.data, node)

    # Sites.

    def record(
        self,
        symbol: Symbol,
        start: tree_sitter.Node,
        end: tree_sitter.Node | None = None,
        receiver: SiteValue | None = None,
        key: tree_sitter.Node | None = None,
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

    def arguments(
        self,
        site: SiteValue,
        nodes: list[tree_sitter.Node],
        values: list[Argument | None],
        scope: Scope,
    ) -> None:
        """
        Gives the site the values `values` of its arguments `nodes`. The
        values passed to a variable-length parameter become one list at its
        position, unless one array is passed there: an array created with
        its elements (`new String[] {a, b}`) is their list, any other value
        stays as it is.
        """
        varargs = self.catalog.varargs(self.sites[site.site].target)
        if varargs is not None and len(values) == varargs:
            array = self.unwrap(nodes[-1])
            initializer = array.child_by_field_name("value")
            if array.type == "array_creation_expression" and initializer is not None:
                items = tuple(self.known(item, scope) for item in _named(initializer))
                values = [*values[:-1], ArrayValue(items)]
            elif values[-1] is not None:
                values = [*values[:-1], ArrayValue((values[-1],))]
        elif varargs is not None and len(values) > varargs:
            values = [*values[: varargs - 1], ArrayValue(tuple(values[varargs - 1 :]))]
        while values and values[-1] is None:
            values.pop()
        self.sites[site.site] = dataclasses.replace(
            self.sites[site.site], arguments=tuple(values), syntax=Syntax.CALL
        )

    def construct(self, site: SiteValue) -> None:
        self.sites[site.site] = dataclasses.replace(
            self.sites[site.site], construction=True
        )

    def hint(self, value: Argument | None) -> str | int | Symbol | None:
        """An argument value as `Catalog.returns` takes it."""
        if isinstance(value, Literal):
            return value.value
        if isinstance(value, SiteValue):
            return self.sites[value.site].target
        return None

    # The file and its classes.

    def program(self, root: tree_sitter.Node) -> None:
        scope = Scope(merge=_merge)
        nodes = [n for n in _named(root) if n.type in TYPE_DECLARATIONS]
        classes = [self.declare(node, scope, "") for node in nodes]
        self.prepare(classes)
        for cls in classes:
            self.walk_class(cls)
        for node in _named(root):
            if node.type not in TYPE_DECLARATIONS and node.type not in (
                "package_declaration",
                "import_declaration",
            ):
                self.statement(node, scope)

        self.links.resolve(self.sites)

    def prepare(self, classes: list[JavaClass]) -> None:
        """Fills in the members of declared classes and their constants."""
        for cls in classes:
            self.fill(cls)
        everything: list[JavaClass] = []
        pending = list(classes)
        while pending:
            cls = pending.pop(0)
            everything.append(cls)
            pending.extend(cls.types.values())
        # Constants may name constants declared later; a second pass finds
        # those.
        for _ in range(2):
            for cls in everything:
                self.find_constants(cls)

    def declare(self, node: tree_sitter.Node, parent: Scope, outer: str) -> JavaClass:
        """
        Declares the type that `node` declares, and its nested types, in
        `parent`: their members are filled in by `fill`.
        """
        name_node = node.child_by_field_name("name")
        simple = self.text(name_node) if name_node is not None else ""
        name = f"{outer}.{simple}" if outer else simple
        body = node.child_by_field_name("body")
        if node.type == "annotation_type_declaration":
            body = None
        cls = JavaClass(name=name, scope=Scope(parent), node=node, body=body)
        self.class_scopes[id(cls.scope)] = cls
        if simple:
            parent.bind(TYPE + simple, cls)
        self.declare_type_parameters(node, cls.scope)
        self.declare_nested(cls)
        return cls

    def declare_nested(self, cls: JavaClass) -> None:
        for member in _members(cls.body):
            name = member.child_by_field_name("name")
            if member.type in TYPE_DECLARATIONS and name is not None:
                cls.types[self.text(name)] = self.declare(member, cls.scope, cls.name)

    def declare_type_parameters(self, node: tree_sitter.Node, scope: Scope) -> None:
        """Binds type parameters to member-less types until `bound_types`."""
        for parameter in _named(node.child_by_field_name("type_parameters")):
            name = next(
                (c for c in parameter.named_children if c.type == "type_identifier"),
                None,
            )
            if name is not None:
                scope.bind(TYPE + self.text(name), LocalType(self.text(name)))

    def bound_types(self, node: tree_sitter.Node, scope: Scope) -> None:
        """
        Gives each type parameter the members of its first bound: `<T
        extends Key>` has at least `Key`'s members.
        """
        for parameter in _named(node.child_by_field_name("type_parameters")):
            children = parameter.named_children
            name = next((c for c in children if c.type == "type_identifier"), None)
            bound = next((c for c in children if c.type == "type_bound"), None)
            if name is None or bound is None:
                continue
            binding = scope.lookup(TYPE + self.text(name))
            first = next(iter(_named(bound)), None)
            if isinstance(binding, LocalType) and first is not None:
                found = self.type_of(first, scope, record=False)
                if found is not None:
                    binding.embedded = [found]

    def fill(self, cls: JavaClass) -> None:
        """Fills in the bases, fields and methods of `cls` and its nested types."""
        scope = cls.scope
        node = cls.node
        if node is not None:
            self.bound_types(node, scope)
            superclass = node.child_by_field_name("superclass")
            first = next(iter(_named(superclass)), None)
            if first is not None:
                cls.superclass = self.type_of(first, scope, record=False)
                if cls.superclass is not None:
                    cls.embedded.append(cls.superclass)
            for clause in node.named_children:
                if clause.type in ("super_interfaces", "extends_interfaces"):
                    for item in _named(next(iter(_named(clause)), None)):
                        found = self.type_of(item, scope, record=False)
                        if found is not None:
                            cls.embedded.append(found)
            if node.type == "record_declaration":
                for parameter in _named(node.child_by_field_name("parameters")):
                    name = parameter.child_by_field_name("name")
                    type_node = parameter.child_by_field_name("type")
                    if name is None or type_node is None:
                        continue
                    found = self.type_of(type_node, scope, record=False)
                    self.add_field(cls, self.text(name), found)
                    self.add_method(cls, self.text(name), found)
        for member in _members(cls.body):
            kind = member.type
            if kind in ("field_declaration", "constant_declaration"):
                type_node = member.child_by_field_name("type")
                found = None
                if type_node is not None:
                    found = self.type_of(type_node, scope, record=False)
                for declarator in member.children_by_field_name("declarator"):
                    name = declarator.child_by_field_name("name")
                    dimensions = declarator.child_by_field_name("dimensions")
                    if name is not None:
                        self.add_field(
                            cls, self.text(name), None if dimensions else found
                        )
            elif kind == "method_declaration":
                name = member.child_by_field_name("name")
                type_node = member.child_by_field_name("type")
                if name is None or type_node is None:
                    continue
                method_scope = Scope(scope)
                self.declare_type_parameters(member, method_scope)
                found = self.type_of(type_node, method_scope, record=False)
                unique = self.text(name) not in cls.methods
                self.add_method(cls, self.text(name), found)
                if (
                    unique
                    and _modifiers(member) & {"static", "private", "final"}
                    and not _named(member.child_by_field_name("parameters"))
                ):
                    cls.methods[self.text(name)] = LocalFunction(
                        (found,), declaration=member.start_byte
                    )
            elif kind == "enum_constant":
                name = member.child_by_field_name("name")
                if name is not None:
                    self.add_field(cls, self.text(name), cls)
        for nested in cls.types.values():
            self.fill(nested)

    def add_field(self, cls: JavaClass, name: str, found: Type | None) -> None:
        cls.fields[name] = found
        cls.scope.bind(name, Value(found))

    def add_method(self, cls: JavaClass, name: str, found: Type | None) -> None:
        existing = cls.methods.get(name)
        if existing is not None and existing.returns != (found,):
            # Overloads with different result types.
            found = None
        cls.methods[name] = LocalFunction(returns=(found,))

    def find_constants(self, cls: JavaClass) -> None:
        """
        Finds the values of the constant fields of `cls`: `final` fields
        (and all interface fields) initialised with a literal, a constant or
        strings joined from them with `+`, or that copy a library constant.
        """
        interface = cls.node is not None and cls.node.type == "interface_declaration"
        for member in _members(cls.body):
            kind = member.type
            if kind not in ("field_declaration", "constant_declaration"):
                continue
            if not (
                interface
                or kind == "constant_declaration"
                or "final" in _modifiers(member)
            ):
                continue
            for declarator in member.children_by_field_name("declarator"):
                name = declarator.child_by_field_name("name")
                value = declarator.child_by_field_name("value")
                if name is None or value is None:
                    continue
                known = self.constant(value, cls)
                if known is None:
                    known = self.copied_constant(value, cls)
                if known is not None:
                    field_name = self.text(name)
                    cls.constants[field_name] = known
                    cls.scope.bind(field_name, Value(cls.fields.get(field_name), known))

    def constant(self, node: tree_sitter.Node, cls: JavaClass) -> Argument | None:
        """
        The value of a constant expression in the body of `cls`: a literal,
        or the site of a library constant that a constant field copies. A
        library constant has its catalog value only where strings are
        joined.
        """
        node = self.unwrap(node)
        if node.type == "cast_expression":
            value = node.child_by_field_name("value")
            target = node.child_by_field_name("type")
            if value is None or target is None:
                return None
            return _convert(self.text(target), self.constant(value, cls))
        if (
            node.type == "binary_expression"
            and not self.adds(node)
            and node.end_byte - node.start_byte < 512
        ):
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            operator = node.child_by_field_name("operator")
            if left and right and operator:
                return arithmetic(
                    self.constant(left, cls),
                    operator.type,
                    self.constant(right, cls),
                    2147483647,
                )
        operands = self.concatenation(node)
        if operands is not None:
            values = [self.constant(o, cls) for o in operands]
            return _joined(
                [
                    self.char(o)
                    or (
                        self.library_value(o, cls)
                        if v is None
                        else self.joined_value(v)
                    )
                    for o, v in zip(operands, values, strict=True)
                ]
            )
        node = self.unwrap(node)
        literal = self.literal(node)
        if literal is not None:
            return literal
        if node.type == "identifier":
            found = self.variable(self.text(node), cls.scope)
            if isinstance(found, Value) and isinstance(
                found.known, (Literal, SiteValue)
            ):
                return found.known
            return None
        if node.type == "field_access":
            owner = node.child_by_field_name("object")
            name = node.child_by_field_name("field")
            if owner is None or name is None:
                return None
            target: object = None
            if owner.type == "this":
                target = cls
            elif owner.type == "identifier":
                target = cls.scope.lookup(TYPE + self.text(owner))
            if isinstance(target, JavaClass):
                found = target.constants.get(self.text(name))
                return found if isinstance(found, (Literal, SiteValue)) else None
        return None

    def copied_constant(
        self, node: tree_sitter.Node, cls: JavaClass
    ) -> SiteValue | None:
        """
        The site of the library constant that the initialiser `node` of a
        constant field of `cls` copies (`ALG = KeyProperties.KEY_ALGORITHM_AES`).
        The initialiser is walked now, before the body, which may use the
        field before its declaration.
        """
        inner = self.unwrap(node)
        if _key(node) not in self.walked:
            if self.library_value(inner, cls) is None:
                return None
            self.walked.add(_key(node))
            self.classes.append(cls)
            try:
                self.evaluate(node, Scope(cls.scope))
            finally:
                self.classes.pop()
        found = self.values.get(_key(inner))
        return found if isinstance(found, SiteValue) else None

    def library_value(self, node: tree_sitter.Node, cls: JavaClass) -> Literal | None:
        """
        The catalog value of the library constant that the expression `node`
        in the body of `cls` names, before the body is walked: an inherited
        or statically imported constant, or a constant of a type named by a
        simple, dotted or fully qualified name.
        """
        node = self.unwrap(node)
        symbol: Symbol | None = None
        if node.type == "identifier":
            name = self.text(node)
            found = self.variable(name, cls.scope)
            symbol = found if isinstance(found, Symbol) else None
            if found is None:
                symbol = self.names.static_member(name)
        elif node.type == "field_access":
            owner = node.child_by_field_name("object")
            name_node = node.child_by_field_name("field")
            parts = self.dotted_parts(owner)
            if parts is None or name_node is None:
                return None
            owner_type = self.dotted_type(parts, cls.scope)
            if isinstance(owner_type, Symbol):
                found = find_member(
                    self.catalog, owner_type, self.text(name_node), SEPARATOR
                )
                symbol = found if isinstance(found, Symbol) else None
        value = None if symbol is None else self.catalog.value(symbol)
        return None if value is None else Literal(value)

    def dotted_parts(self, node: tree_sitter.Node | None) -> list[str] | None:
        """The names of `a.b.c` written as identifiers and field accesses."""
        parts: list[str] = []
        while node is not None and node.type == "field_access":
            field = node.child_by_field_name("field")
            if field is None or field.type != "identifier":
                return None
            parts.append(self.text(field))
            node = node.child_by_field_name("object")
        if node is None or node.type != "identifier":
            return None
        parts.append(self.text(node))
        parts.reverse()
        return parts

    def walk_class(self, cls: JavaClass) -> None:
        """Walks the declaration of `cls`: its header, members and nested types."""
        node = cls.node
        if node is not None and node.type == "annotation_type_declaration":
            return
        scope = cls.scope
        self.classes.append(cls)
        outer, self.labels = self.labels, {}
        saved, self.abrupt = self.abrupt, None
        try:
            if node is not None:
                self.type_parameters(node, scope)
                for child in _named(node.child_by_field_name("superclass")):
                    self.type_of(child, scope)
                for clause in node.named_children:
                    if clause.type in ("super_interfaces", "extends_interfaces"):
                        for item in _named(next(iter(_named(clause)), None)):
                            self.type_of(item, scope)
                if node.type == "record_declaration":
                    for parameter in _named(node.child_by_field_name("parameters")):
                        type_node = parameter.child_by_field_name("type")
                        if type_node is not None:
                            self.type_of(type_node, scope)
            for member in _members(cls.body):
                self.member(member, cls)
        finally:
            self.labels = outer
            self.abrupt = saved
            self.classes.pop()

    def member(self, node: tree_sitter.Node, cls: JavaClass) -> None:
        """Walks a member of the body of `cls`."""
        kind = node.type
        scope = cls.scope
        if kind in TYPE_DECLARATIONS:
            name = node.child_by_field_name("name")
            nested = cls.types.get(self.text(name)) if name is not None else None
            if nested is not None:
                self.walk_class(nested)
            return
        if kind in ("field_declaration", "constant_declaration"):
            self.fields(node, scope)
        elif kind in (
            "method_declaration",
            "constructor_declaration",
            "compact_constructor_declaration",
        ):
            self.method(node, scope)
        elif kind == "enum_constant":
            self.enum_constant(node, cls)
        elif kind == "static_initializer":
            for child in _named(node):
                self.statement(child, scope)
        else:
            self.statement(node, scope)

    def fields(self, node: tree_sitter.Node, scope: Scope) -> None:
        type_node = node.child_by_field_name("type")
        if type_node is not None:
            self.type_of(type_node, scope)
        for declarator in node.children_by_field_name("declarator"):
            value = declarator.child_by_field_name("value")
            if value is not None and _key(value) not in self.walked:
                self.evaluate(value, Scope(scope))
                name = declarator.child_by_field_name("name")
                if (
                    name
                    and "final" in _modifiers(node)
                    and value.type == "method_invocation"
                ):
                    known = self.known(value, scope)
                    if isinstance(known, SiteValue):
                        self.classes[-1].constants[self.text(name)] = known

    def method(self, node: tree_sitter.Node, parent: Scope) -> None:
        scope = Scope(parent)
        self.declare_type_parameters(node, scope)
        self.bound_types(node, scope)
        self.type_parameters(node, scope)
        type_node = node.child_by_field_name("type")
        if type_node is not None:
            self.type_of(type_node, scope)
        self.parameters(node.child_by_field_name("parameters"), scope)
        for child in node.named_children:
            if child.type == "throws":
                for item in _named(child):
                    self.type_of(item, scope)
        body = node.child_by_field_name("body")
        if body is not None:
            completes = run_statements(self.block(_named(body), scope))
            name = node.child_by_field_name("name")
            if name and not completes:
                target = self.classes[-1].methods.get(self.text(name))
                if target and target.declaration == node.start_byte:
                    self.returns(node, body, self.text(name))

    def returns(
        self, node: tree_sitter.Node, body: tree_sitter.Node, name: str
    ) -> None:
        stack = [body]
        values = []
        while stack:
            child = stack.pop()
            if child.type in ("lambda_expression", "class_body"):
                continue
            if child.type == "method_invocation":
                called = child.child_by_field_name("name")
                if called and self.text(called) == name:
                    return
            if child.type == "return_statement":
                parts = _named(child)
                values.append(
                    self.values.get(_key(self.unwrap(parts[0])))
                    if len(parts) == 1
                    else None
                )
            stack.extend(child.named_children)
        self.links.returned(node.start_byte, values)

    def type_parameters(self, node: tree_sitter.Node, scope: Scope) -> None:
        """Records the types in the bounds of type parameters."""
        for parameter in _named(node.child_by_field_name("type_parameters")):
            for bound in parameter.named_children:
                if bound.type == "type_bound":
                    for item in _named(bound):
                        self.type_of(item, scope)

    def parameters(self, node: tree_sitter.Node | None, scope: Scope) -> None:
        """Binds formal parameters, whose values are not known."""
        for parameter in _named(node):
            if parameter.type not in ("formal_parameter", "spread_parameter"):
                continue
            type_node = parameter.child_by_field_name("type")
            if type_node is None:
                type_node = next(
                    (c for c in _named(parameter) if c.type in TYPE_NODES), None
                )
            found = self.type_of(type_node, scope) if type_node is not None else None
            name = parameter.child_by_field_name("name")
            if name is None:
                declarator = next(
                    (
                        c
                        for c in parameter.named_children
                        if c.type == "variable_declarator"
                    ),
                    None,
                )
                if declarator is not None:
                    name = declarator.child_by_field_name("name")
            array = (
                parameter.child_by_field_name("dimensions") is not None
                or parameter.type == "spread_parameter"
            )
            if name is not None:
                binding = (
                    Primitive if not array and _primitive(type_node) else Reference
                )
                scope.bind(self.text(name), binding(None if array else found))

    def enum_constant(self, node: tree_sitter.Node, cls: JavaClass) -> None:
        for argument in _named(node.child_by_field_name("arguments")):
            self.evaluate(argument, cls.scope)
        body = node.child_by_field_name("body")
        if body is not None:
            self.anonymous(body, cls, cls.scope)

    def anonymous(
        self, body: tree_sitter.Node, base: Type | None, scope: Scope
    ) -> JavaClass:
        """Declares and walks an anonymous class whose base is `base`."""
        outer = self.classes[-1].name if self.classes else ""
        cls = JavaClass(name=outer, scope=Scope(scope), body=body)
        self.class_scopes[id(cls.scope)] = cls
        cls.superclass = base
        if base is not None:
            cls.embedded.append(base)
        self.declare_nested(cls)
        self.prepare([cls])
        self.walk_class(cls)
        return cls

    def local_class(self, node: tree_sitter.Node, scope: Scope) -> None:
        """A class declared in a block: visible from its declaration on."""
        outer = self.classes[-1].name if self.classes else ""
        cls = self.declare(node, scope, outer)
        self.prepare([cls])
        self.walk_class(cls)

    # Statements.

    def block(self, nodes: list[tree_sitter.Node], scope: Scope) -> Steps:
        completes = True
        for node in nodes:
            completes = yield self.visit(node, scope)
        return completes

    def statement(self, node: tree_sitter.Node, scope: Scope) -> None:
        run_statements(self.visit(node, scope))

    def visit(self, node: tree_sitter.Node, scope: Scope) -> Steps:
        kind = node.type
        if kind in SKIPPED:
            return True
        if kind in LOOPS:
            writes = assigned_in(node)
            scope.invalidate(writes)
            yield from self.walk_statement(node, scope)
            scope.invalidate(writes)
            return True
        if kind in ("try_statement", "try_with_resources_statement"):
            return (yield from self.try_statement(node, scope))
        return (yield from self.walk_statement(node, scope))

    def try_statement(self, node: tree_sitter.Node, scope: Scope) -> Steps:
        """Pass normal and labeled exits through one walk of the cleanup."""
        children = _named(node)
        final = next((c for c in children if c.type == "finally_clause"), None)
        if final is None or not any(_named(c) for c in _named(final)):
            return (yield from self.protected_paths(node, scope))

        marks = [(exits, len(exits)) for exits in self.labels.values()]
        outer = self.abrupt
        abrupt = Cleanup(node.start_byte, scope)
        self.abrupt = abrupt
        normal = yield from self.protected_paths(node, scope)
        self.abrupt = outer

        # A break in finally replaces the pending exit. Detach only breaks
        # crossing this cleanup and let new ones go straight to their label.
        pending = [
            (exits, exits[start:]) for exits, start in marks if len(exits) > start
        ]
        for exits, start in marks:
            del exits[start:]
        inputs = [path for _, breaks in pending for path in breaks]
        inputs.extend(abrupt.paths.values())
        if normal and not inputs:
            return (yield self.visit(final, scope))
        if normal:
            inputs.append(scope)
        if not (yield from self.cleanup(final, scope, inputs)):
            return False
        for exits, paths in pending:
            exits.extend(paths)
        abrupt.propagate(outer)
        return normal

    def protected_paths(self, node: tree_sitter.Node, scope: Scope) -> Steps:
        """Only normal completions from the body and handlers flow past the try."""
        handlers = [c for c in _named(node) if c.type == "catch_clause"]
        path = scope.fork() if handlers else scope
        normal = yield from self.try_body(node, path)
        if not handlers:
            return normal
        ends = [path] if normal else []
        writes = assigned_in(node)
        for child in handlers:
            handler = scope.fork()
            handler.invalidate(writes)
            if (yield self.visit(child, handler)):
                ends.append(handler)
        if ends:
            scope.join(ends)
        return bool(ends)

    def try_body(self, node: tree_sitter.Node, scope: Scope) -> Steps:
        """Closing a resource may throw on any path leaving the body."""
        body = node.child_by_field_name("body")
        if body is None:
            return False
        resources = node.child_by_field_name("resources")
        if resources is None:
            return (yield self.visit(body, scope))
        inner = scope.block()
        for resource in _named(resources):
            self.resource(resource, inner)
        outer = self.abrupt
        if outer is None:
            return (yield self.visit(body, inner))

        marks = [(exits, len(exits)) for exits in self.labels.values()]
        closing = Cleanup(node.start_byte, scope)
        self.abrupt = closing
        normal = yield self.visit(body, inner)
        self.abrupt = outer
        if normal:
            outer.save(scope)
        for exits, start in marks:
            for path in exits[start:]:
                outer.save(path)
        closing.propagate(outer, may_throw=True)
        return normal

    def cleanup(
        self, final: tree_sitter.Node, scope: Scope, inputs: list[Scope]
    ) -> Steps:
        """Walk cleanup once and propagate only its completing writes to each exit."""
        cleanup = scope.fork()
        cleanup.join_incoming(inputs)
        before = {name: cleanup.lookup(name) for name in assigned_in(final)}
        if not (yield self.visit(final, cleanup)):
            return False
        changed = frozenset(
            name for name, old in before.items() if old is not cleanup.lookup(name)
        )
        for path in inputs:
            self.apply_cleanup(cleanup, path, changed)
        return True

    def apply_cleanup(self, scope: Scope, path: Scope, names: frozenset[str]) -> None:
        """Copy cleanup writes only to declarations visible at the break target."""
        for name in names:
            current: Scope | None = scope
            while current and current.get(name) is None:
                current = current.parent
            if current and (destination := path.enclosing(current)):
                value = current.get(name)
                destination.assign(
                    name, value.known if isinstance(value, Value) else None
                )

    def walk_statement(self, node: tree_sitter.Node, scope: Scope) -> Steps:
        kind = node.type
        if kind == "local_variable_declaration":
            self.declaration(node, scope)
        elif kind in ("block", "constructor_body"):
            return (yield from self.block(_named(node), scope.block()))
        elif kind in TYPE_DECLARATIONS:
            self.local_class(node, scope)
        elif kind == "if_statement":
            return (yield from self.if_statement(node, scope))
        elif kind == "labeled_statement":
            return (yield from self.labeled_statement(node, scope))
        elif kind == "catch_clause":
            return (yield from self.catch(node, scope))
        else:
            return (yield from self.control_flow(node, scope))
        return True

    def control_flow(self, node: tree_sitter.Node, scope: Scope) -> Steps:
        kind = node.type
        if kind == "for_statement":
            yield from self.for_statement(node, scope)
        elif kind == "enhanced_for_statement":
            yield from self.enhanced_for(node, scope)
        elif kind == "explicit_constructor_invocation":
            self.constructor_call(node, scope)
        elif kind in ("while_statement", "do_statement"):
            yield from self.loop(node, scope)
        elif kind == "finally_clause":
            return (yield from self.block(_named(node), scope))
        elif kind == "synchronized_statement":
            return (yield from self.synchronized(node, scope))
        elif kind in ("switch_expression", "switch_statement"):
            self.switch(node, scope.fork())
        else:
            self.statement_children(node, scope)
        return kind not in ABRUPT

    def synchronized(self, node: tree_sitter.Node, scope: Scope) -> Steps:
        """Enter the monitor after evaluation, before any write in the body."""
        body = node.child_by_field_name("body")
        for lock in _named(node):
            if lock != body:
                self.evaluate(lock, scope.block())
                if self.abrupt and self.unwrap(lock).type != "this":
                    self.abrupt.save(scope)
        return body is None or (yield self.visit(body, scope))

    def labeled_statement(self, node: tree_sitter.Node, scope: Scope) -> Steps:
        parts = _named(node)
        if len(parts) != 2:
            return True
        label, body = parts
        name = self.text(label)
        exits: list[Scope] = []
        self.labels[name] = exits
        path = scope.fork()
        completes = yield self.visit(body, path)
        del self.labels[name]
        if completes:
            exits.append(path)
        if exits:
            scope.join_incoming(exits)
        return bool(exits)

    def break_statement(self, node: tree_sitter.Node, scope: Scope) -> None:
        for label in _named(node):
            exits = self.labels.get(self.text(label))
            if exits is not None:
                exits.append(scope.fork())

    def assertion(self, node: tree_sitter.Node, scope: Scope) -> None:
        # The detail expression runs only on failure, which throws.
        parts = _named(node)
        enabled = scope.fork()
        if parts:
            self.evaluate(parts[0], enabled.block())
        failure = enabled.fork()
        for detail in parts[1:]:
            self.evaluate(detail, failure.block())
        if self.abrupt:
            self.abrupt.save(failure)
        scope.join([scope, enabled])

    def statement_children(self, node: tree_sitter.Node, scope: Scope) -> None:
        kind = node.type
        if kind == "break_statement":
            self.break_statement(node, scope)
        elif kind == "assert_statement":
            self.assertion(node, scope)
        elif kind != "continue_statement":
            # A continue label names a destination, not a value read.
            self.walk_children(node, scope)
        if (
            self.abrupt
            and (target := _exit_target(node, self.yield_target)) is not None
        ):
            self.abrupt.save(scope, target)

    def walk_children(self, node: tree_sitter.Node, scope: Scope) -> None:
        # A switch inside one of these wrappers produces a value, including
        # a switch used directly as another switch expression's rule.
        if node.type in (
            "parenthesized_expression",
            "expression_statement",
            "return_statement",
            "yield_statement",
            "throw_statement",
        ):
            for child in _named(node):
                self.evaluate(child, scope.block())
        elif node.type in STATEMENTS or node.type == "switch_block":
            for child in _named(node):
                self.statement(child, scope)
        else:
            # The pattern variables of an expression end with it.
            self.evaluate(node, scope.block())

    def for_statement(self, node: tree_sitter.Node, scope: Scope) -> Steps:
        inner = scope.block()
        updates = node.children_by_field_name("update")
        initializers = node.children_by_field_name("init")
        for child in initializers:
            yield self.visit(child, inner)
        for child in _named(node):
            if child not in initializers:
                inner.invalidate(assigned_in(child))
        for child in _named(node):
            if child not in updates and child not in initializers:
                yield self.visit(child, inner)
        for update in updates:
            self.evaluate(update, inner)
        return True

    def if_statement(self, node: tree_sitter.Node, scope: Scope) -> Steps:
        """Keep pattern variables after an if when the opposite arm exits."""
        condition = node.child_by_field_name("condition")
        consequence = node.child_by_field_name("consequence")
        alternative = node.child_by_field_name("alternative")
        tested = scope.block()
        if condition:
            self.evaluate(condition, tested)
        when_true, when_false = self.introduced(condition)
        yes = scope.fork()
        positive = consequence is None or (
            yield self.visit(consequence, _narrowed(yes, tested, when_true))
        )
        negative = alternative is None or (
            yield self.visit(alternative, _narrowed(scope, tested, when_false))
        )
        if positive and negative:
            scope.join([yes, scope])
        elif positive:
            scope.join([yes])
            _copy(tested, scope, when_true)
        elif negative:
            _copy(tested, scope, when_false)
        return positive or negative

    def loop(self, node: tree_sitter.Node, scope: Scope) -> Steps:
        """
        `while` and `do`: the body of `while` sees the pattern variables
        of a match that held, and the code after the loop those of a match
        that failed, unless a `break` may leave the loop.
        """
        condition = node.child_by_field_name("condition")
        body = node.child_by_field_name("body")
        tested = scope.block()
        when_true, when_false = self.introduced(condition)
        if node.type == "do_statement":
            if body is not None:
                yield self.visit(body, scope.block())
            if condition is not None:
                self.evaluate(condition, tested)
        else:
            if condition is not None:
                self.evaluate(condition, tested)
            if body is not None:
                yield self.visit(body, _narrowed(scope, tested, when_true))
        if body is None or not _breaks(body):
            _copy(tested, scope, when_false)
        return True

    def introduced(
        self, node: tree_sitter.Node | None
    ) -> tuple[frozenset[str], frozenset[str]]:
        """
        The pattern variables that the condition `node` introduces when it
        is true and when it is false (JLS 6.3.1).
        """
        if node is None:
            return frozenset(), frozenset()
        kind = node.type
        if kind == "parenthesized_expression":
            children = _named(node)
            if len(children) == 1:
                return self.introduced(children[0])
        elif kind == "unary_expression":
            operator = node.child_by_field_name("operator")
            if operator is not None and operator.type == "!":
                when_true, when_false = self.introduced(
                    node.child_by_field_name("operand")
                )
                return when_false, when_true
        elif kind == "binary_expression":
            operator = node.child_by_field_name("operator")
            left = self.introduced(node.child_by_field_name("left"))
            right = self.introduced(node.child_by_field_name("right"))
            if operator is not None and operator.type == "&&":
                return left[0] | right[0], frozenset()
            if operator is not None and operator.type == "||":
                return frozenset(), left[1] | right[1]
        elif kind == "instanceof_expression":
            names: set[str] = set()
            name = node.child_by_field_name("name")
            if name is not None:
                names.add(self.text(name))
            stack = [c for c in (node.child_by_field_name("pattern"),) if c]
            while stack:
                current = stack.pop()
                children = _named(current)
                if current.type in ("type_pattern", "record_pattern_component"):
                    if len(children) > 1 and children[-1].type == "identifier":
                        names.add(self.text(children[-1]))
                else:
                    stack.extend(children)
            return frozenset(names), frozenset()
        return frozenset(), frozenset()

    def declaration(self, node: tree_sitter.Node, scope: Scope) -> None:
        """A local variable declaration: `Cipher c = …`, `var c = …`."""
        type_node = node.child_by_field_name("type")
        inferred = type_node is not None and self.text(type_node) == "var"
        declared = None
        if type_node is not None and not inferred:
            declared = self.type_of(type_node, scope)
        for declarator in node.children_by_field_name("declarator"):
            self.declarator(declarator, declared, inferred, scope)

    def declarator(
        self,
        node: tree_sitter.Node,
        declared: Type | None,
        inferred: bool,
        scope: Scope,
    ) -> None:
        name = node.child_by_field_name("name")
        value = node.child_by_field_name("value")
        # The pattern variables of the initialiser end with it.
        inner = scope.block()
        found = self.evaluate(value, inner) if value is not None else None
        if node.child_by_field_name("dimensions") is not None:
            declared, found = None, None
        if name is None:
            return
        text = self.text(name)
        known = None
        if value is not None:
            known = self.known(value, inner)
        declaration = node.parent
        primitive = declaration and _primitive(declaration.child_by_field_name("type"))
        binding = Reference
        if primitive and not node.child_by_field_name("dimensions"):
            binding = Primitive
        elif inferred:
            binding = Value
        scope.bind(text, binding(found if inferred else declared, known))

    def enhanced_for(self, node: tree_sitter.Node, scope: Scope) -> Steps:
        """`for (Cipher c : ciphers)`: the variable is not known."""
        inner = scope.block()
        value = node.child_by_field_name("value")
        if value is not None:
            self.evaluate(value, scope.block())
        type_node = node.child_by_field_name("type")
        found = None
        if type_node is not None and self.text(type_node) != "var":
            found = self.type_of(type_node, inner)
        name = node.child_by_field_name("name")
        if name is not None:
            array = node.child_by_field_name("dimensions") is not None
            inner.bind(self.text(name), Value(None if array else found))
        body = node.child_by_field_name("body")
        if body is not None:
            yield self.visit(body, inner)
        return True

    def resource(self, node: tree_sitter.Node, scope: Scope) -> None:
        """A resource of `try (…)`: a declaration or an existing variable."""
        name = node.child_by_field_name("name")
        if name is None:
            for child in _named(node):
                self.evaluate(child, scope)
            return
        type_node = node.child_by_field_name("type")
        inferred = type_node is not None and self.text(type_node) == "var"
        declared = None
        if type_node is not None and not inferred:
            declared = self.type_of(type_node, scope)
        value = node.child_by_field_name("value")
        inner = scope.block()
        found = self.evaluate(value, inner) if value is not None else None
        known = self.known(value, inner) if value is not None else None
        scope.bind(self.text(name), Value(found if inferred else declared, known))

    def catch(self, node: tree_sitter.Node, scope: Scope) -> Steps:
        completes = True
        inner = scope.block()
        for child in _named(node):
            if child.type == "catch_formal_parameter":
                types = [
                    self.type_of(item, inner)
                    for part in _named(child)
                    if part.type == "catch_type"
                    for item in _named(part)
                ]
                name = child.child_by_field_name("name")
                if name is not None:
                    found = types[0] if len(types) == 1 else None
                    inner.bind(self.text(name), Value(found))
            else:
                completes = yield self.visit(child, inner)
        return completes

    def constructor_call(self, node: tree_sitter.Node, scope: Scope) -> None:
        """
        `super(…)` or `this(…)` in a constructor. `super(…)` in a class
        that extends a catalog class constructs that class.
        """
        constructor = node.child_by_field_name("constructor")
        arguments = node.child_by_field_name("arguments")
        for child in _named(node):
            if child not in (constructor, arguments):
                self.evaluate(child, scope)
        site = None
        superclass = self.classes[-1].superclass if self.classes else None
        if (
            constructor is not None
            and constructor.type == "super"
            and isinstance(superclass, Symbol)
            and self.catalog.is_type(superclass)
        ):
            site = self.record(superclass, constructor)
            self.construct(site)
        values = self.walk_arguments(arguments, scope)
        if site is not None:
            self.arguments(site, _named(arguments), values, scope)

    def walk_arguments(
        self, arguments: tree_sitter.Node | None, scope: Scope
    ) -> list[Argument | None]:
        """Walks the arguments of a call; returns their known values."""
        values: list[Argument | None] = []
        for argument in _named(arguments):
            self.evaluate(argument, scope)
            values.append(self.known(argument, scope))
        return values

    def switch(self, node: tree_sitter.Node, scope: Scope) -> None:
        """A switch statement or expression: each case has a scope of its own."""
        condition = node.child_by_field_name("condition")
        if condition is not None:
            self.evaluate(condition, scope.block())
        for case in _named(node.child_by_field_name("body")):
            inner = scope.fork().block()
            for child in _named(case):
                if child.type == "switch_label":
                    for label in _named(child):
                        if label.type == "pattern":
                            self.pattern(label, inner)
                        elif label.type == "guard":
                            for guard in _named(label):
                                self.evaluate(guard, inner)
                        else:
                            self.evaluate(label, inner)
                else:
                    self.statement(child, inner)

    def pattern(self, node: tree_sitter.Node, scope: Scope) -> None:
        """Binds the variables of a type or record pattern."""
        stack = [node]
        while stack:
            current = stack.pop()
            kind = current.type
            children = _named(current)
            if kind in ("type_pattern", "record_pattern_component") and children:
                type_node, name = children[0], children[-1]
                found = None
                if self.text(type_node) != "var":
                    found = self.type_of(type_node, scope)
                if name is not type_node and name.type == "identifier":
                    scope.bind(self.text(name), Value(found))
            elif kind == "record_pattern" and children:
                self.type_of(children[0], scope)
                stack.extend(reversed(children[1:]))
            else:
                stack.extend(reversed(children))

    def lambda_(self, node: tree_sitter.Node, scope: Scope) -> None:
        """A lambda: typed parameters have their types, untyped ones none."""
        inner = Scope(scope)
        parameters = node.child_by_field_name("parameters")
        if parameters is not None:
            if parameters.type == "formal_parameters":
                self.parameters(parameters, inner)
            elif parameters.type == "identifier":
                inner.bind(self.text(parameters), UNKNOWN)
            else:
                for name in _named(parameters):
                    inner.bind(self.text(name), UNKNOWN)
        body = node.child_by_field_name("body")
        if body is None:
            return
        if body.type == "block":
            outer, self.labels = self.labels, {}
            saved, self.abrupt = self.abrupt, None
            try:
                run_statements(self.block(_named(body), inner))
            finally:
                self.labels = outer
                self.abrupt = saved
        else:
            self.evaluate(body, inner)

    # Expressions.

    def discarded(self, statement: tree_sitter.Node | None) -> bool:
        """A switch expression uses the result of its rule's expression statement."""
        if statement is None or statement.type != "expression_statement":
            return False
        rule = statement.parent
        if rule is None or rule.type != "switch_rule":
            return True
        block = rule.parent
        switch = block.parent if block else None
        return switch is not None and switch.start_byte != self.yield_target

    def reference_copy(self, node: tree_sitter.Node, scope: Scope) -> bool:
        """A plain local copy cannot unbox. Its enclosing expression still can."""
        parent = node.parent
        if node.type == "assignment_expression":
            if not self.discarded(parent):
                return False
            left = node.child_by_field_name("left")
            value = _assigned_value(node)
            if (
                not left
                or not value
                or not isinstance(scope.lookup(self.text(left)), Reference)
            ):
                return False
        elif parent and parent.type == "variable_declarator":
            declaration = parent.parent
            if declaration is None or _primitive(
                declaration.child_by_field_name("type")
            ):
                return False
            value = node
        else:
            return False
        source = self.unwrap(value)
        return source.type == "null_literal" or (
            source.type == "identifier"
            and isinstance(scope.lookup(self.text(source)), Reference)
        )

    def safe_expression(self, node: tree_sitter.Node, scope: Scope) -> bool:
        """Prove safety from operations and declared types, never a folded value."""
        if self.reference_copy(node, scope):
            return True
        node = self.unwrap(node)
        if node.type == "assignment_expression":
            right = _assigned_value(node)
            if right is None:
                return False
            node = self.unwrap(right)
        # Switch selectors and arms are evaluated separately.
        if node.type in ("switch_expression", "this"):
            return True
        pending = [node]
        while pending:
            operand = pending.pop()
            if _simple_operations(operand):
                pending.extend(_named(operand))
            elif not self.safe_operand(operand, scope):
                return False
        return True

    def safe_operand(self, node: tree_sitter.Node, scope: Scope) -> bool:
        """A reference can require an implicit null check, even in a condition."""
        if node.type == "identifier":
            binding = scope.lookup(self.text(node))
            parent = node.parent
            if parent is not None and parent.type == "resource":
                # Reading an existing resource does not unbox it. Closing it
                # is a separate operation on the way out of the body.
                return isinstance(binding, Value)
            return isinstance(binding, Primitive)
        return node.type in INTEGERS or node.type in (
            "true",
            "false",
            "character_literal",
            "string_literal",
            "decimal_floating_point_literal",
            "hex_floating_point_literal",
        )

    def evaluate(self, node: tree_sitter.Node, scope: Scope) -> Type | None:
        """
        Walks the expression `node`, recording sites, and returns its type.
        Method chains and `+` chains nest deeper than recursion allows, so
        each subexpression is evaluated by a generator (`expression`) that
        yields the subexpressions it needs the types of, run from a stack.
        """
        if self.abrupt and not self.safe_expression(node, scope):
            self.abrupt.save(scope, writes=assigned_in(node))
        stack = [self.expression(node, scope)]
        found: Type | None = None
        while stack:
            try:
                child = stack[-1].send(found)
            except StopIteration as stop:
                stack.pop()
                found = stop.value
            else:
                found = None
                if child.type in STATEMENTS:
                    self.statement(child, scope)
                elif child.type not in SKIPPED:
                    stack.append(self.expression(child, scope))
        return found

    def expression(self, node: tree_sitter.Node, scope: Scope) -> Expression:
        """
        Walks the expression `node`, yielding each subexpression to have it
        evaluated and receive its type, and returns the type of `node`.
        """
        kind = node.type
        if kind in ("identifier", "field_access", "this"):
            ref = yield from self.reference(node, scope)
            return ref.type if isinstance(ref, Value) else None
        if kind == "method_invocation":
            return (yield from self.call(node, scope))
        if kind == "object_creation_expression":
            return (yield from self.creation(node, scope))
        if kind == "parenthesized_expression":
            inner = _named(node)
            return (yield inner[0]) if len(inner) == 1 else None
        if kind == "cast_expression":
            # `(A & B) x` casts to an intersection of types, whose members
            # are not tracked.
            types = [
                self.type_of(t, scope) for t in node.children_by_field_name("type")
            ]
            found = types[0] if len(types) == 1 else None
            value = node.child_by_field_name("value")
            if value is not None:
                yield value
            return found
        if kind == "instanceof_expression":
            left = node.child_by_field_name("left")
            if left is not None:
                yield left
            right = node.child_by_field_name("right")
            pattern = node.child_by_field_name("pattern")
            name = node.child_by_field_name("name")
            if right is not None:
                found = self.type_of(right, scope)
                if name is not None:
                    scope.bind(self.text(name), Value(found))
            if pattern is not None:
                self.pattern(pattern, scope)
            return None
        if kind == "ternary_expression":
            return (yield from self.ternary(node, scope))
        if kind == "assignment_expression":
            return (yield from self.assignment(node, scope))
        if kind == "update_expression":
            scope.invalidate(assigned_in(node))
        if (
            kind == "binary_expression"
            and (op := node.child_by_field_name("operator"))
            and op.type in ("&&", "||")
        ):
            return (yield from self.short_circuit(node, scope))
        if kind == "lambda_expression":
            self.lambda_(node, scope)
            return None
        if kind == "switch_expression":
            scope.invalidate(assigned_in(node))
            outer, self.yield_target = self.yield_target, node.start_byte
            self.switch(node, scope.fork())
            self.yield_target = outer
            return None
        if kind == "method_reference":
            yield from self.method_reference(node, scope)
            return None
        if kind == "class_literal":
            type_node = next(iter(_named(node)), None)
            if type_node is not None:
                self.type_of(type_node, scope)
                site = self.values.get(_key(type_node))
                if site is not None:
                    self.values[_key(node)] = site
            return None
        if kind == "array_creation_expression":
            type_node = node.child_by_field_name("type")
            if type_node is not None:
                self.type_of(type_node, scope)
            for child in _named(node):
                if child != type_node:
                    yield child
            return None
        if kind in TYPE_NODES:
            self.type_of(node, scope)
            return None
        # `+` chains are thousands long in generated code.
        children = self.operands(node) if kind == "binary_expression" else _named(node)
        for child in children:
            if child.type in TYPE_NODES:
                self.type_of(child, scope)
            else:
                yield child
        return None

    def short_circuit(self, node: tree_sitter.Node, scope: Scope) -> Expression:
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        if left:
            yield left
        before = scope.fork()
        if right:
            yield right
        scope.join([before, scope.fork()])
        return None

    def ternary(self, node: tree_sitter.Node, scope: Scope) -> Expression:
        condition = node.child_by_field_name("condition")
        if condition is not None:
            yield condition
        branches = [
            node.child_by_field_name("consequence"),
            node.child_by_field_name("alternative"),
        ]
        before = scope.fork()
        types = []
        paths = []
        alternatives = []
        for branch in branches:
            scope.join([before])
            types.append((yield branch) if branch is not None else None)
            alternatives.append(self.known(branch, scope) if branch else None)
            paths.append(scope.fork())
        if alternatives[0] and alternatives[0] == alternatives[1]:
            self.values[_key(node)] = alternatives[0]
        scope.join(paths)
        return join_types(types[0], types[1])

    def assignment(self, node: tree_sitter.Node, scope: Scope) -> Expression:
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        if left is not None:
            first = len(self.sites)
            yield left
            site = self.values.get(_key(self.unwrap(left)))
            if isinstance(site, SiteValue) and site.site >= first:
                self.sites[site.site] = dataclasses.replace(
                    self.sites[site.site], syntax=Syntax.WRITE
                )
        found = (yield right) if right is not None else None
        if left and (target := self.unwrap(left)).type == "identifier":
            operator = node.child_by_field_name("operator")
            known = (
                self.known(right, scope)
                if right and operator and operator.type == "="
                else None
            )
            scope.assign(self.text(target), known)
            if known:
                self.values[_key(node)] = known
        return found

    def operands(self, node: tree_sitter.Node) -> list[tree_sitter.Node]:
        """The operands of nested binary expressions, left to right."""
        found: list[tree_sitter.Node] = []
        stack = [node]
        while stack:
            current = stack.pop()
            if current.type == "binary_expression":
                left = current.child_by_field_name("left")
                right = current.child_by_field_name("right")
                stack.extend(c for c in (right, left) if c is not None)
            else:
                found.append(current)
        return found

    def call(self, node: tree_sitter.Node, scope: Scope) -> Expression:
        """A method call; returns the type of its result."""
        owner = node.child_by_field_name("object")
        name = node.child_by_field_name("name")
        arguments = node.child_by_field_name("arguments")
        type_arguments = node.child_by_field_name("type_arguments")
        for argument in _named(type_arguments):
            self.type_of(argument, scope)
        if name is None:
            return None
        method = self.text(name)
        target: Symbol | LocalFunction | Value | None = None
        receiver: SiteValue | None = None
        if owner is None:
            target = self.unqualified_method(method)
        elif owner.type == "super":
            target = self.super_member(method)
        else:
            ref = yield from self.reference(owner, scope)
            if isinstance(ref, Value):
                target = self.member_of(ref.type, method, method=True)
                known = self.known(owner, scope)
                receiver = known if isinstance(known, SiteValue) else None
            elif isinstance(ref, TypeName):
                target = self.member_of(ref.type, method, method=True)
        site = None
        if isinstance(target, Symbol) and self.catalog.declares(target):
            site = self.record(target, owner or name, name, receiver, key=node)
            if owner and not receiver:
                self.links.receiver(site, _key(self.unwrap(owner)))
        values: list[Argument | None] = []
        for argument in _named(arguments):
            yield argument
            values.append(self.known(argument, scope))
        if site is not None:
            self.arguments(site, _named(arguments), list(values), scope)
        if isinstance(target, Symbol):
            results = self.catalog.returns(target, [self.hint(v) for v in values])
            return results[0] if results else None
        if isinstance(target, LocalFunction):
            if target.declaration is not None and not values:
                self.links.calls[_key(node)] = target.declaration
            return target.returns[0] if target.returns else None
        return None

    def creation(self, node: tree_sitter.Node, scope: Scope) -> Expression:
        """`new T(…)`, also with a class body (an anonymous class)."""
        type_node = node.child_by_field_name("type")
        arguments = node.child_by_field_name("arguments")
        body = next((c for c in node.named_children if c.type == "class_body"), None)
        for child in _named(node):
            if child not in (type_node, arguments, body) and child.type not in (
                "type_arguments",
            ):
                yield child
        found = self.type_of(type_node, scope) if type_node is not None else None
        site = self.values.get(_key(type_node)) if type_node is not None else None
        values: list[Argument | None] = []
        for argument in _named(arguments):
            yield argument
            values.append(self.known(argument, scope))
        if isinstance(site, SiteValue):
            self.construct(site)
            self.arguments(site, _named(arguments), values, scope)
            self.values[_key(node)] = site
        if body is not None:
            return self.anonymous(body, found, scope)
        return found

    def method_reference(
        self, node: tree_sitter.Node, scope: Scope
    ) -> Generator[tree_sitter.Node, Type | None, None]:
        """`Type::m`, `expr::m` and `Type::new`."""
        children = node.children
        owner = next((c for c in children if c.is_named), None)
        last = children[-1] if children else None
        if owner is None or last is None or owner == last:
            return
        target: Symbol | LocalFunction | Value | None = None
        if owner.type == "super":
            if last.type == "identifier":
                target = self.super_member(self.text(last))
        elif owner.type in TYPE_NODES - {"type_identifier"}:
            found = self.type_of(owner, scope)
            if last.type == "new":
                site = self.values.get(_key(owner))
                if isinstance(site, SiteValue):
                    self.construct(site)
                return
            target = self.member_of(found, self.text(last), method=True)
        else:
            ref = yield from self.reference(owner, scope)
            if last.type == "new":
                if isinstance(ref, TypeName) and isinstance(ref.type, Symbol):
                    if self.catalog.is_type(ref.type):
                        self.construct(self.record(ref.type, node))
                return
            if isinstance(ref, (Value, TypeName)):
                target = self.member_of(ref.type, self.text(last), method=True)
        if isinstance(target, Symbol) and self.catalog.declares(target):
            self.record(target, node)

    # Names and members.

    def reference(self, node: tree_sitter.Node, scope: Scope) -> Resolving:
        """
        What a name or a dotted name refers to: a value, a type or a
        package. Other expressions are evaluated for their values.
        """
        chain: list[tree_sitter.Node] = []
        current = node
        while current.type == "field_access":
            chain.append(current)
            owner = current.child_by_field_name("object")
            if owner is None:
                return Value(None)
            current = owner
        if current.type == "identifier":
            ref: Ref = self.first_name(current, scope)
        elif current.type == "this":
            ref = Value(self.classes[-1] if self.classes else None)
        elif current.type == "super":
            ref = Value(None)
        else:
            ref = Value((yield current))
        for access in reversed(chain):
            name = access.child_by_field_name("field")
            if name is None:
                return Value(None)
            if name.type == "this":
                # `Outer.this`.
                ref = Value(ref.type if isinstance(ref, TypeName) else None)
                continue
            ref = self.member_ref(ref, self.text(name), access)
        return ref

    def first_name(self, node: tree_sitter.Node, scope: Scope) -> Ref:
        """
        A simple name in an expression: a variable, a field (also
        inherited, or statically imported), a type, or else a package.
        """
        name = self.text(node)
        found = self.variable(name, scope)
        if isinstance(found, Value):
            if found.known is not None:
                self.values[_key(node)] = found.known
            return found
        if isinstance(found, Symbol):
            return self.field_read(found, node)
        imported = self.names.static_member(name)
        if imported is not None and not self.catalog.is_type(imported):
            return self.field_read(imported, node)
        found_type = self.simple_type(name, scope)
        if found_type is not None:
            return TypeName(found_type)
        if imported is not None:
            return TypeName(imported)
        return Package(name)

    def variable(self, name: str, scope: Scope) -> Value | Symbol | None:
        """
        The variable `name` seen from `scope`, searched as Java does: from
        the innermost scope outwards, where a class's scope holds its own
        fields and those it inherits (a catalog field is a Symbol).
        """
        current: Scope | None = scope
        while current is not None:
            cls = self.class_scopes.get(id(current))
            if cls is not None:
                found = self.member_of(cls, name, method=False)
                if isinstance(found, (Value, Symbol)):
                    return found
            binding = current.get(name)
            if isinstance(binding, Value):
                return binding
            current = current.parent
        return None

    def field_read(self, symbol: Symbol, node: tree_sitter.Node) -> Value:
        """Records a read of the catalog field or constant `symbol`."""
        if self.catalog.declares(symbol):
            self.record(symbol, node)
        return Value(self.catalog.field_type(symbol))

    def member_ref(self, ref: Ref, name: str, node: tree_sitter.Node) -> Ref:
        """`x.name`, where `x` refers to `ref`."""
        if isinstance(ref, Package):
            symbol = Symbol(name, frozenset({ref.name}))
            if self.catalog.is_type(symbol):
                return TypeName(symbol)
            return Package(f"{ref.name}.{name}")
        owner = ref.type
        if isinstance(ref, TypeName):
            nested = self.nested_type(owner, name)
            if nested is not None:
                return TypeName(nested)
        found = self.member_of(owner, name, method=False)
        if isinstance(found, Symbol):
            if self.catalog.is_type(found):
                return TypeName(found)
            return self.field_read(found, node)
        if isinstance(found, Value):
            if isinstance(found.known, (Literal, SiteValue)):
                self.values[_key(node)] = found.known
            return found
        return Value(None)

    def nested_type(self, owner: Type | None, name: str) -> Type | None:
        """The type `name` nested in `owner`, if it is one."""
        if isinstance(owner, JavaClass):
            return owner.types.get(name)
        if isinstance(owner, Symbol):
            member = find_member(self.catalog, owner, name, SEPARATOR)
            if member is not None and self.catalog.is_type(member):
                return member
        return None

    def member_of(
        self, owner: Type | None, name: str, method: bool
    ) -> Symbol | LocalFunction | Value | None:
        """
        The member `name` of a value of type `owner`: a catalog member (also
        inherited), or a method (with `method`) or field of a type of the
        file, searching its bases breadth-first.
        """
        queue: list[Type | None] = [owner]
        seen: set[int] = set()
        while queue:
            current = queue.pop(0)
            if isinstance(current, Symbol):
                found = find_member(self.catalog, current, name, SEPARATOR)
                if found is not None:
                    return found
                continue
            if current is None or id(current) in seen:
                continue
            seen.add(id(current))
            if method and name in current.methods:
                return current.methods[name]
            if not method and name in current.fields:
                known = None
                if isinstance(current, JavaClass):
                    known = current.constants.get(name)
                return Value(current.fields[name], known)
            queue.extend(current.embedded)
        return None

    def unqualified_method(self, name: str) -> Symbol | LocalFunction | Value | None:
        """
        `m(…)`: a method of the innermost enclosing class that has one
        (inherited ones included), else a statically imported one.
        """
        for cls in reversed(self.classes):
            found = self.member_of(cls, name, method=True)
            if found is not None:
                return found
        return self.names.static_member(name)

    def super_member(self, name: str) -> Symbol | LocalFunction | Value | None:
        """`super.m(…)`: a method of the bases of the enclosing class."""
        if not self.classes:
            return None
        for base in self.classes[-1].embedded:
            found = self.member_of(base, name, method=True)
            if found is not None:
                return found
        return None

    # Types.

    def simple_type(self, name: str, scope: Scope) -> Type | None:
        """
        The type a simple name names: a type parameter or a type the file
        declares (innermost first), a member type of a catalog base of an
        enclosing class, else what the imports and the package say.
        """
        binding = scope.lookup(TYPE + name)
        if isinstance(binding, (LocalType, Symbol)):
            return binding
        for cls in reversed(self.classes):
            for base in cls.embedded:
                nested = self.nested_type(base, name)
                if nested is not None:
                    return nested
        return self.names.simple_type(name)

    def type_of(
        self, node: tree_sitter.Node, scope: Scope, record: bool = True
    ) -> Type | None:
        """
        The type that the type `node` names, generics left out; None for
        arrays and primitive types. With `record`, each catalog type it
        names is recorded as a type reference: `Map<String, Cipher>` names
        `Cipher`.
        """
        kind = node.type
        if kind == "type_identifier" or kind == "identifier":
            found = self.simple_type(self.text(node), scope)
        elif kind == "scoped_type_identifier":
            found = self.scoped_type(node, scope, record)
        elif kind == "generic_type":
            children = _named(node)
            found = self.type_of(children[0], scope, record) if children else None
            for child in children[1:]:
                self.type_arguments(child, scope, record)
            site = self.values.get(_key(children[0])) if children else None
            if site is not None:
                self.values[_key(node)] = site
            return found
        elif kind in ("array_type", "annotated_type", "type_arguments", "wildcard"):
            for child in _named(node):
                if child.type != "dimensions":
                    found = self.type_of(child, scope, record)
                    if kind == "annotated_type":
                        return found
            return None
        elif kind == "type_list" or kind == "intersection_type":
            for child in _named(node):
                self.type_of(child, scope, record)
            return None
        else:
            return None
        if record and isinstance(found, Symbol) and self.catalog.is_type(found):
            self.record(found, node)
        return found

    def type_arguments(
        self, node: tree_sitter.Node, scope: Scope, record: bool
    ) -> None:
        for child in _named(node):
            self.type_of(child, scope, record)

    def scoped_type(
        self, node: tree_sitter.Node, scope: Scope, record: bool
    ) -> Type | None:
        """
        A dotted type name: a nested type of a type (`KeyStore.Entry`) or a
        type of a package (`javax.crypto.Mac`).
        """
        parts: list[str] = []
        stack = [node]
        while stack:
            current = stack.pop()
            if current.type == "scoped_type_identifier":
                stack.extend(reversed(_named(current)))
            elif current.type == "generic_type":
                children = _named(current)
                if children:
                    stack.append(children[0])
                for child in children[1:]:
                    self.type_arguments(child, scope, record)
            elif current.type in ("type_identifier", "identifier"):
                parts.append(self.text(current))
        if not parts:
            return None
        return self.dotted_type(parts, scope)

    def dotted_type(self, parts: list[str], scope: Scope) -> Type | None:
        """The type named `parts[0].parts[1]…`: nested types or a package's."""
        found: Type | None = self.simple_type(parts[0], scope)
        if found is None:
            return self.names.resolve_dotted(".".join(parts))
        for part in parts[1:]:
            if isinstance(found, JavaClass):
                found = found.types.get(part)
            elif isinstance(found, Symbol):
                found = Symbol(f"{found.name}{SEPARATOR}{part}", found.modules)
            else:
                return None
        return found

    # Values.

    def known(self, node: tree_sitter.Node, scope: Scope) -> Argument | None:
        """
        The value of the expression `node`, already walked, if it is known:
        a literal, a site's value, a constant field, a local with a
        known value on this path, or a supported expression over these.
        """
        node = self.unwrap(node)
        if node.type == "cast_expression":
            value = node.child_by_field_name("value")
            target = node.child_by_field_name("type")
            if value is None or target is None:
                return None
            return _convert(self.text(target), self.known(value, scope))
        if (
            node.type == "binary_expression"
            and not self.adds(node)
            and node.end_byte - node.start_byte < 512
        ):
            return self.binary_value(node, scope)
        if node.type == "ternary_expression":
            return self.values.get(_key(node))
        operands = self.concatenation(node)
        if operands is not None:
            values = [self.known(operand, scope) for operand in operands]
            return _joined(
                [
                    self.char(o) or self.joined_value(v)
                    for o, v in zip(operands, values, strict=True)
                ]
            )
        return self.simple_value(node, scope)

    def simple_value(self, node: tree_sitter.Node, scope: Scope) -> Argument | None:
        found = self.values.get(_key(node))
        if found is not None:
            return found
        literal = self.literal(node)
        if literal is not None:
            return literal
        if node.type == "identifier":
            found = self.variable(self.text(node), scope)
            if isinstance(found, Value):
                return found.known
        return None

    def binary_value(self, node: tree_sitter.Node, scope: Scope) -> Argument | None:
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        operator = node.child_by_field_name("operator")
        if left and right and operator:
            return arithmetic(
                self.known(left, scope),
                operator.type,
                self.known(right, scope),
                2147483647,
            )
        return None

    def joined_value(self, value: Argument | None) -> Literal | None:
        """
        The value of an operand of `+`: a literal, or the catalog value of a
        library constant that the operand reads.
        """
        if isinstance(value, Literal):
            return value
        if isinstance(value, SiteValue):
            found = self.catalog.value(self.sites[value.site].target)
            return None if found is None else Literal(found)
        return None

    def char(self, node: tree_sitter.Node) -> Char | None:
        """The character of a char literal that is an operand of `+`."""
        node = self.unwrap(node)
        if node.type != "character_literal":
            return None
        value = char_value(self.text(node))
        return None if value is None else Char(value)

    def unwrap(self, node: tree_sitter.Node) -> tree_sitter.Node:
        """Remove parentheses, preserving casts that may change the value."""
        while node.type == "parenthesized_expression":
            children = _named(node)
            if len(children) != 1:
                break
            node = children[0]
        return node

    def concatenation(self, node: tree_sitter.Node) -> list[tree_sitter.Node] | None:
        """
        The operands of a `+` chain, or None if `node` is not one. `+` groups
        from the left, so brackets around a left operand change nothing, but
        a bracketed right operand is one operand: in `"AES_" + (BITS + 8)`
        the numbers are added, not joined.
        """
        current = self.unwrap(node)
        if current.type != "binary_expression" or not self.adds(current):
            return None
        found: list[tree_sitter.Node] = []
        while current.type == "binary_expression" and self.adds(current):
            left = current.child_by_field_name("left")
            right = current.child_by_field_name("right")
            if left is None or right is None:
                return None
            found.append(right)
            current = self.unwrap(left)
        found.append(current)
        found.reverse()
        return found

    def adds(self, node: tree_sitter.Node) -> bool:
        operator = node.child_by_field_name("operator")
        return operator is not None and operator.type == "+"

    def literal(self, node: tree_sitter.Node) -> Literal | None:
        """The value of a string or integer literal."""
        if node.type == "string_literal":
            value = string_value(self.text(node))
            return None if value is None else Literal(value)
        if node.type in INTEGERS:
            number = integer_value(self.text(node))
            return None if number is None else Literal(number)
        return None


def _convert(target: str, value: Argument | None) -> Argument | None:
    """Apply Java's integral narrowing conversion before using the result."""
    if not isinstance(value, Literal) or not isinstance(value.value, int):
        return value
    width = {"byte": 8, "short": 16, "int": 32, "long": 64}.get(target)
    if width is None:
        return None
    sign = 1 << (width - 1)
    return Literal((value.value + sign) % (sign * 2) - sign)


def _narrowed(scope: Scope, tested: Scope, names: frozenset[str]) -> Scope:
    """A scope inside `scope` with the pattern variables `names` of `tested`."""
    inner = scope.block()
    _copy(tested, inner, names)
    return inner


def _copy(source: Scope, target: Scope, names: frozenset[str]) -> None:
    bound = source.names()
    for name in names:
        if name in bound:
            target.bind(name, bound[name])


ABRUPT = frozenset(
    {
        "return_statement",
        "throw_statement",
        "break_statement",
        "continue_statement",
        "yield_statement",
    }
)


LOOPS = frozenset(
    {
        "while_statement",
        "do_statement",
        "for_statement",
        "enhanced_for_statement",
        "switch_expression",
        "switch_statement",
    }
)


def _breaks(body: tree_sitter.Node) -> bool:
    """
    Whether the loop body `body` may contain a `break` that leaves the
    loop: an unlabelled one outside nested loops and switches, or any
    labelled one.
    """
    stack = [(body, False)]
    while stack:
        current, nested = stack.pop()
        if current.type == "break_statement":
            if not nested or _named(current):
                return True
            continue
        if current.type in ("lambda_expression", "class_body"):
            continue
        inner = nested or current.type in LOOPS
        stack.extend((c, inner) for c in _named(current))
    return False


def _joined(values: list[Literal | Char | None]) -> Literal | None:
    """
    Values joined with `+` as Java does it, left to right: known only if
    every value is, and only once a string joins them (`1 + 2 + "a"` and
    `'a' + 'b' + "c"` add first). A char joins as its character.
    """
    if not values or any(v is None for v in values):
        return None
    result: str | int | Char | None = None
    for value in values:
        assert value is not None
        part = value.value if isinstance(value, Literal) else value
        if result is None:
            result = part
        elif isinstance(result, str) or isinstance(part, str):
            result = f"{_text(result)}{_text(part)}"
        elif isinstance(result, int) and isinstance(part, int):
            added = arithmetic(Literal(result), "+", Literal(part), 2147483647)
            if not added:
                return None
            result = added.value
        else:
            return None
        if isinstance(result, str) and len(result) > MAX_LITERAL:
            return None
    return Literal(result) if isinstance(result, (int, str)) else None


def _text(value: str | int | Char) -> str:
    """A joined value as text: a char is its character."""
    return value.character if isinstance(value, Char) else str(value)


def _literal(value: Argument | None) -> Literal | None:
    return value if isinstance(value, Literal) else None
