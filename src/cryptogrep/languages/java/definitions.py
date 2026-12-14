"""What a Java source file of a library exports, for building catalogs."""

from __future__ import annotations

import re
from pathlib import Path

import tree_sitter

from ...model import Definition, TypeRef
from ...treesitter import node_text
from .literals import integer_value, string_value

SPACE = re.compile(r"\s+")
# Innermost type arguments: `<String>` in `Map<String, List<String>>`.
GENERIC = re.compile(r"<[^<>]*>")
TYPE_DECLARATIONS = frozenset(
    {
        "class_declaration",
        "interface_declaration",
        "enum_declaration",
        "record_declaration",
    }
)
# Names of `java.lang`, which every file imports on demand. No shipped
# catalog describes them, so results and bases of these types are unknown.
JAVA_LANG = frozenset(
    {
        "AutoCloseable",
        "Boolean",
        "Byte",
        "CharSequence",
        "Character",
        "Class",
        "ClassLoader",
        "Cloneable",
        "Comparable",
        "Double",
        "Enum",
        "Error",
        "Exception",
        "Float",
        "IllegalArgumentException",
        "IllegalStateException",
        "Integer",
        "Iterable",
        "Long",
        "Math",
        "Module",
        "Number",
        "Object",
        "Process",
        "Record",
        "Runnable",
        "RuntimeException",
        "SecurityException",
        "Short",
        "String",
        "StringBuffer",
        "StringBuilder",
        "System",
        "Thread",
        "Throwable",
        "UnsupportedOperationException",
        "Void",
    }
)
PRIMITIVE = frozenset(
    {"integral_type", "floating_point_type", "boolean_type", "void_type"}
)
# The declared types of constants whose literal values catalogs record.
STRING_TYPES = frozenset({"String", "java.lang.String"})
INTEGER_TYPES = frozenset({"byte", "short", "int", "long"})
INTEGER_LITERALS = frozenset(
    {
        "decimal_integer_literal",
        "hex_integer_literal",
        "octal_integer_literal",
        "binary_integer_literal",
    }
)


class Definitions:
    """
    The public and protected types of one file of a library rooted at
    `root`, with their public and protected methods, fields and nested
    types. The module is the package the file declares.
    """

    def __init__(
        self, path: Path, root: Path, data: bytes, node: tree_sitter.Node
    ) -> None:
        self.path = path
        self.root = root
        self.data = data
        self.node = node
        self.package = ""
        self.single_type: dict[str, str] = {}
        self.on_demand: list[str] = []
        # The dotted names of the types the file declares.
        self.declared: set[str] = set()
        self.found: list[Definition] = []

    def text(self, node: tree_sitter.Node) -> str:
        return node_text(self.data, node)

    def definitions(self) -> list[Definition]:
        types: list[tree_sitter.Node] = []
        for child in self.node.named_children:
            if child.type == "package_declaration":
                name = _dotted(self.data, child)
                if name is not None:
                    self.package = name
            elif child.type == "import_declaration":
                self.add_import(child)
            elif child.type in TYPE_DECLARATIONS:
                types.append(child)
        for node in types:
            self.declare(node, "")
        for node in types:
            self.type(node, "", frozenset(), not _visible(node, False))
        return self.found

    def add_import(self, node: tree_sitter.Node) -> None:
        name = _dotted(self.data, node)
        if name is None or any(c.type == "static" for c in node.children):
            return
        if any(c.type == "asterisk" for c in node.children):
            self.on_demand.append(name)
        else:
            self.single_type[name.rpartition(".")[2]] = name

    def declare(self, node: tree_sitter.Node, outer: str) -> None:
        """Notes the names of the types `node` and its nested types declare."""
        name_node = node.child_by_field_name("name")
        if name_node is None:
            return
        name = f"{outer}.{self.text(name_node)}" if outer else self.text(name_node)
        self.declared.add(name)
        for member in _members(node):
            if member.type in TYPE_DECLARATIONS:
                self.declare(member, name)

    def type(
        self,
        node: tree_sitter.Node,
        outer: str,
        parameters: frozenset[str],
        private: bool,
    ) -> None:
        """
        A type and its public and protected members. A top-level type that
        is not public is `private`: not listed, but public types that extend
        it get its members (`build` copies them).
        """
        name_node = node.child_by_field_name("name")
        if name_node is None:
            return
        name = f"{outer}.{self.text(name_node)}" if outer else self.text(name_node)
        parameters = parameters | _type_parameters(self.data, node)
        bases: list[TypeRef] = []
        superclass = node.child_by_field_name("superclass")
        clauses = [c for c in node.named_children if c.type in _BASE_CLAUSES]
        for base in [*_named(superclass), *(t for c in clauses for t in _types(c))]:
            found = self.resolve(base, name, parameters)
            if found is not None:
                bases.append(found)
        interface = node.type == "interface_declaration"
        self.found.append(
            Definition(
                self.package,
                name,
                is_type=True,
                bases=tuple(bases),
                is_interface=interface,
                private=private,
            )
        )
        if node.type == "record_declaration":
            for component in _named(node.child_by_field_name("parameters")):
                component_name = component.child_by_field_name("name")
                type_node = component.child_by_field_name("type")
                if component_name is not None:
                    result = self.resolve(type_node, name, parameters)
                    self.add(
                        f"{name}.{self.text(component_name)}",
                        private,
                        returns=(result,),
                    )
        for member in _members(node):
            kind = member.type
            if kind == "enum_constant":
                constant = member.child_by_field_name("name")
                if constant is not None:
                    self.add(
                        f"{name}.{self.text(constant)}",
                        private,
                        value_type=TypeRef(self.package, name),
                    )
                continue
            if not _visible(member, interface):
                continue
            if kind in TYPE_DECLARATIONS:
                # Copied onto the types that extend a private type, its
                # nested types would be internals under public names.
                if not private:
                    self.type(member, name, parameters, private)
            elif kind == "method_declaration":
                self.method(member, name, parameters, private)
            elif kind in ("field_declaration", "constant_declaration"):
                self.field(member, name, parameters, interface, private)

    def method(
        self,
        node: tree_sitter.Node,
        owner: str,
        parameters: frozenset[str],
        private: bool,
    ) -> None:
        name = node.child_by_field_name("name")
        if name is None:
            return
        own = _type_parameters(self.data, node)
        type_node = node.child_by_field_name("type")
        result = self.resolve(type_node, owner, parameters | own)
        named_type = None
        if type_node is not None and self.text(type_node) in own:
            named_type = self.class_parameter(node, self.text(type_node))
        formals = _named(node.child_by_field_name("parameters"))
        varargs = None
        if formals and formals[-1].type == "spread_parameter":
            varargs = len(formals)
        self.add(
            f"{owner}.{self.text(name)}",
            private,
            returns=(result,),
            named_type=named_type,
            varargs=varargs,
        )

    def class_parameter(self, node: tree_sitter.Node, parameter: str) -> int | None:
        """The position of the method's parameter of type `Class<parameter>`."""
        for position, formal in enumerate(
            _named(node.child_by_field_name("parameters")), 1
        ):
            type_node = formal.child_by_field_name("type")
            if type_node is not None and type_node.type == "generic_type":
                if SPACE.sub("", self.text(type_node)) == f"Class<{parameter}>":
                    return position
        return None

    def field(
        self,
        node: tree_sitter.Node,
        owner: str,
        parameters: frozenset[str],
        interface: bool,
        private: bool,
    ) -> None:
        modifiers = _modifiers(node)
        static = interface or "static" in modifiers
        constant = interface or {"static", "final"} <= modifiers
        type_node = node.child_by_field_name("type")
        found = self.resolve(type_node, owner, parameters)
        for declarator in node.children_by_field_name("declarator"):
            name = declarator.child_by_field_name("name")
            # Serialization's version number is not part of the API.
            if name is None or self.text(name) == "serialVersionUID":
                continue
            array = declarator.child_by_field_name("dimensions") is not None
            value = None
            if constant and not array and type_node is not None:
                value = self.constant_value(
                    type_node, declarator.child_by_field_name("value")
                )
            self.add(
                f"{owner}.{self.text(name)}",
                private,
                value_type=None if array else found,
                is_field=not static,
                value=value,
            )

    def constant_value(
        self, type_node: tree_sitter.Node, node: tree_sitter.Node | None
    ) -> str | int | None:
        """
        The value of a constant of type `type_node` initialized with `node`:
        a string literal for a `String`, an integer literal (optionally
        negated) for an integral type other than `char`.
        """
        if node is None:
            return None
        declared = SPACE.sub("", self.text(type_node))
        if declared in STRING_TYPES and node.type == "string_literal":
            return string_value(self.text(node))
        if declared not in INTEGER_TYPES:
            return None
        sign = 1
        if node.type == "unary_expression" and self.text(node).startswith("-"):
            operand = node.child_by_field_name("operand")
            if operand is None:
                return None
            sign, node = -1, operand
        if node.type not in INTEGER_LITERALS:
            return None
        value = integer_value(self.text(node))
        return None if value is None else sign * value

    def add(
        self,
        name: str,
        private: bool,
        returns: tuple[TypeRef | None, ...] = (),
        value_type: TypeRef | None = None,
        is_field: bool = False,
        named_type: int | None = None,
        value: str | int | None = None,
        varargs: int | None = None,
    ) -> None:
        self.found.append(
            Definition(
                self.package,
                name,
                returns=returns,
                value_type=value_type,
                is_field=is_field,
                named_type=named_type,
                private=private,
                value=value,
                varargs=varargs,
            )
        )

    # Type names.

    def resolve(
        self, node: tree_sitter.Node | None, owner: str, parameters: frozenset[str]
    ) -> TypeRef | None:
        """
        The type that the type `node`, written in the body of `owner`, names:
        generics are left out; arrays, primitive types and type parameters
        are unknown.
        """
        if node is None or node.type in PRIMITIVE or node.type == "array_type":
            return None
        if node.type == "generic_type":
            children = _named(node)
            return self.resolve(children[0], owner, parameters) if children else None
        if node.type == "annotated_type":
            inner = [c for c in _named(node) if c.type not in ("annotation",)]
            return self.resolve(inner[-1], owner, parameters) if inner else None
        if node.type not in ("type_identifier", "scoped_type_identifier"):
            return None
        text = SPACE.sub("", self.type_text(node))
        while "<" in text:
            text, count = GENERIC.subn("", text)
            if not count:
                return None
        parts = text.split(".")
        if not all(parts) or parts[0] in parameters:
            return None
        first = self.simple(parts[0], owner)
        if first is not None:
            if len(parts) == 1:
                return first
            return TypeRef(first.module, ".".join([first.name, *parts[1:]]))
        if len(parts) == 1:
            return None
        return self.qualified(parts)

    def type_text(self, node: tree_sitter.Node) -> str:
        """
        The text of a type without its type-use annotations, which a
        qualified name may hold: `javax.crypto.@Nullable Cipher`.
        """
        if node.type in ("marker_annotation", "annotation"):
            return ""
        if node.child_count == 0:
            return self.text(node)
        return "".join(self.type_text(child) for child in node.children)

    def simple(self, name: str, owner: str) -> TypeRef | None:
        """A simple type name, in Java's order (see `resolve`)."""
        # Types of the file, from the innermost enclosing type out.
        scope = owner
        while True:
            candidate = f"{scope}.{name}" if scope else name
            if candidate in self.declared:
                return TypeRef(self.package, candidate)
            if not scope:
                break
            scope = scope.rpartition(".")[0]
        if name in self.single_type:
            return self.qualified(self.single_type[name].split("."))
        if self.exists(self.package, name):
            return TypeRef(self.package, name)
        inside = [p for p in self.on_demand if self.exists(p, name)]
        if inside:
            return TypeRef(inside[0], name)
        if name in JAVA_LANG:
            return None
        outside = [p for p in self.on_demand if not self.is_package(p)]
        if len(outside) == 1:
            return TypeRef(outside[0], name)
        return None

    def qualified(self, parts: list[str]) -> TypeRef:
        """
        A fully qualified type name: the longest prefix that is a directory
        under the root is its package, else all but the last segment.
        """
        for end in range(len(parts) - 1, 0, -1):
            if self.is_package(".".join(parts[:end])):
                return TypeRef(".".join(parts[:end]), ".".join(parts[end:]))
        return TypeRef(".".join(parts[:-1]), parts[-1])

    def is_package(self, package: str) -> bool:
        return self.root.joinpath(*package.split(".")).is_dir()

    def exists(self, package: str, name: str) -> bool:
        return self.root.joinpath(*package.split("."), f"{name}.java").is_file()


_BASE_CLAUSES = ("super_interfaces", "extends_interfaces")


def _named(node: tree_sitter.Node | None) -> list[tree_sitter.Node]:
    if node is None:
        return []
    return [
        child
        for child in node.named_children
        if child.type not in ("line_comment", "block_comment", "modifiers")
    ]


def _types(clause: tree_sitter.Node) -> list[tree_sitter.Node]:
    """The types of an `implements` or `extends` clause."""
    return [t for child in _named(clause) for t in _named(child)]


def _members(node: tree_sitter.Node) -> list[tree_sitter.Node]:
    members: list[tree_sitter.Node] = []
    for child in _named(node.child_by_field_name("body")):
        if child.type == "enum_body_declarations":
            members.extend(_named(child))
        else:
            members.append(child)
    return members


def _modifiers(node: tree_sitter.Node) -> set[str]:
    found: set[str] = set()
    for modifiers in node.children:
        if modifiers.type == "modifiers":
            for modifier in modifiers.children:
                found.update(token.type for token in modifier.children)
                found.add(modifier.type)
    return found


def _visible(node: tree_sitter.Node, interface: bool) -> bool:
    """
    Whether a declaration is API: public or protected, or in an interface,
    anything not private.
    """
    modifiers = _modifiers(node)
    if interface:
        return "private" not in modifiers
    return bool(modifiers & {"public", "protected"})


def _type_parameters(data: bytes, node: tree_sitter.Node) -> frozenset[str]:
    names: set[str] = set()
    for parameter in _named(node.child_by_field_name("type_parameters")):
        for child in parameter.named_children:
            if child.type == "type_identifier":
                names.add(node_text(data, child))
                break
    return frozenset(names)


def _dotted(data: bytes, node: tree_sitter.Node) -> str | None:
    for child in node.named_children:
        if child.type in ("scoped_identifier", "identifier"):
            return SPACE.sub("", node_text(data, child))
    return None
