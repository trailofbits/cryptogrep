"""
What a Python module of a library exports, for building catalogs: from a
stub (`.pyi`) or, without one, from the source (`.py`).
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import tree_sitter

from ...model import Definition, TypeRef
from ...treesitter import Grammar, node_text

SEPARATOR = "."
# Modules whose names in annotations are not library types.
TYPING_MODULES = {
    "typing",
    "typing_extensions",
    "collections.abc",
    "_typeshed",
    "abc",
    "types",
    "builtins",
}
# Generic types whose first argument is the type of the value.
TRANSPARENT = {
    "Optional",
    "Final",
    "ClassVar",
    "Annotated",
    "Required",
    "NotRequired",
    "ReadOnly",
}
# Bases that make a class an enumeration, whose class attributes are its
# members. A base named like one of these from another module of the
# library (`cryptography.utils.Enum`) derives from it.
ENUMS = {"Enum", "IntEnum", "Flag", "IntFlag", "StrEnum", "ReprEnum"}
# Bases that add no members a catalog lists.
IGNORED_BASES = {"Generic", "Protocol", "object", "ABC", "NamedTuple", "TypedDict"}
PROPERTIES = {"property", "cached_property", "functools.cached_property"}


def module_name(path: Path, root: Path) -> str:
    """The dotted module path of a file: `a/b/__init__.pyi` is `a.b`."""
    parts = list(path.relative_to(root).with_suffix("").parts)
    if parts and parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def _field(node: tree_sitter.Node, name: str) -> tree_sitter.Node | None:
    return node.child_by_field_name(name)


def _private(name: str) -> bool:
    return name.startswith("_") and not (name.startswith("__") and name.endswith("__"))


def _dunder(name: str) -> bool:
    return name.startswith("__") and name.endswith("__")


class Definitions:
    """
    Collects the definitions of one module: classes and their methods,
    properties, attributes and enum members, functions, annotated module
    variables, and re-exports (`from m import n as n`, names in `__all__`
    that the module imports, and `X = m.n`). Statements in every branch of
    `if` and `try` count, so version branches and overloads give several
    definitions of one name, which `build` merges.
    """

    def __init__(
        self, data: bytes, module: str, package: str, grammar: Grammar
    ) -> None:
        self.data = data
        self.module = module
        self.package = package
        self.grammar = grammar
        self.private = any(_private(p) or _dunder(p) for p in module.split("."))
        # Imported names: a module path, or a name in a module.
        self.imports: dict[str, str | TypeRef] = {}
        self.classes: set[str] = set()
        self.enums: set[str] = set()
        self.exported: set[str] = set()
        # Functions with `@overload` definitions, whose implementation the
        # overloads describe.
        self.overloaded: set[str] = set()
        self.found: list[Definition] = []

    def text(self, node: tree_sitter.Node) -> str:
        return node_text(self.data, node)

    def module_definitions(self, root: tree_sitter.Node) -> list[Definition]:
        statements = list(_statements(root))
        for node in statements:
            self.declare(node)
        names: set[str] = set()
        for node in statements:
            names |= self.statement(node)
        for name in sorted(self.exported - names):
            imported = self.imports.get(name)
            if isinstance(imported, TypeRef):
                self.add(name, reexport_of=imported)
        return self.found

    # Names: imports, classes and `__all__`.

    def absolute(self, node: tree_sitter.Node) -> str:
        """The module a `from` import names, relative imports resolved."""
        if node.type != "relative_import":
            return self.text(node)
        prefix = node.named_children[0] if node.named_children else None
        dots = len(self.text(prefix)) if prefix is not None else 1
        base = self.package.split(".") if self.package else []
        base = base[: len(base) - (dots - 1)] if dots > 1 else base
        rest = [self.text(c) for c in node.named_children[1:]]
        return ".".join(base + rest)

    def declare(self, node: tree_sitter.Node) -> None:
        if node.type == "import_statement":
            for name in node.children_by_field_name("name"):
                if name.type == "aliased_import":
                    path = _field(name, "name")
                    alias = _field(name, "alias")
                    if path is not None and alias is not None:
                        self.imports[self.text(alias)] = self.text(path)
                else:
                    top = self.text(name).split(".")[0]
                    self.imports[top] = top
        elif node.type == "import_from_statement":
            module_node = _field(node, "module_name")
            if module_node is None:
                return
            module = self.absolute(module_node)
            for name in node.children_by_field_name("name"):
                imported = name
                alias = name
                if name.type == "aliased_import":
                    imported = _field(name, "name") or name
                    alias = _field(name, "alias") or name
                ref = TypeRef(module, self.text(imported))
                self.imports[self.text(alias)] = ref
                if name.type == "aliased_import" and self.text(alias) == ref.name:
                    # `from m import n as n` re-exports `n`.
                    self.exported.add(ref.name)
        elif node.type in ("class_definition", "decorated_definition"):
            definition = _definition(node)
            if definition.type == "class_definition":
                name = _field(definition, "name")
                if name is not None:
                    self.classes.add(self.text(name))
        elif node.type in ("assignment", "augmented_assignment"):
            left = _field(node, "left")
            right = _field(node, "right")
            if left is not None and self.text(left) == "__all__" and right:
                self.exported |= {
                    self.text(child)[1:-1]
                    for child in right.named_children
                    if child.type == "string"
                }

    # References to types.

    def ref(self, node: tree_sitter.Node, owner: str | None = None) -> TypeRef | None:
        """The type that an annotation or base class refers to, if any."""
        return self.annotated(node, owner)[0]

    def annotated(
        self, node: tree_sitter.Node | None, owner: str | None
    ) -> tuple[TypeRef | None, bool]:
        """The type an annotation refers to, and whether it is `None`."""
        while node is not None and node.type in ("type", "parenthesized_expression"):
            node = node.named_children[0] if node.named_children else None
        if node is None:
            return None, False
        kind = node.type
        if kind == "none":
            return None, True
        if kind == "string":
            return self.string(node, owner)
        if kind in ("identifier", "attribute"):
            return self.name(node, owner), False
        if kind in ("generic_type", "subscript"):
            if kind == "generic_type":
                head = _field(node, "type")
                parameters = _field(node, "type_parameters")
                arguments = parameters.named_children if parameters else []
            else:
                head = _field(node, "value")
                arguments = node.children_by_field_name("subscript")
            name = self.text(head).rpartition(".")[2] if head is not None else ""
            if name == "Union":
                return self.union(arguments, owner), False
            if name in TRANSPARENT and arguments:
                return self.annotated(arguments[0], owner)
            return None, False
        if kind == "union_type" or (
            kind == "binary_operator"
            and (operator := _field(node, "operator")) is not None
            and operator.type == "|"
        ):
            return self.union(_union_members(node), owner), False
        return None, False

    def union(
        self, members: list[tree_sitter.Node], owner: str | None
    ) -> TypeRef | None:
        annotated = [self.annotated(member, owner) for member in members]
        types = [ref for ref, none in annotated if not none]
        return types[0] if len(types) == 1 else None

    def string(
        self, node: tree_sitter.Node, owner: str | None
    ) -> tuple[TypeRef | None, bool]:
        children = node.named_children
        if len(children) != 3 or children[1].type != "string_content":
            return None, False
        code = b"(" + self.data[children[1].start_byte : children[1].end_byte] + b")"
        tree = self.grammar.parse(code)
        expressions = tree.root_node.named_children
        if tree.root_node.has_error or len(expressions) != 1:
            return None, False
        inner = Definitions(code, self.module, self.package, self.grammar)
        inner.imports, inner.classes = self.imports, self.classes
        return inner.annotated(expressions[0], owner)

    def name(self, node: tree_sitter.Node, owner: str | None = None) -> TypeRef | None:
        """
        The definition a name or attribute refers to through the module's
        imports and classes: `rsa.RSAPrivateKey`, `Self`, `rust.aead.AESGCM`.
        An attribute of an imported name is written as a module path
        (`rust_openssl.aead.AESGCM` is `AESGCM` in `…_rust.openssl.aead`).
        """
        parts = self.text(node).split(".")
        if any(not part.isidentifier() for part in parts):
            return None
        first = parts[0]
        if len(parts) == 1 and first == "Self" and owner is not None:
            return TypeRef(self.module, owner)
        imported = self.imports.get(first)
        if isinstance(imported, str):
            module = ".".join([imported, *parts[1:-1]])
            if len(parts) == 1 or module in TYPING_MODULES:
                return None
            return TypeRef(module, parts[-1])
        if isinstance(imported, TypeRef):
            if imported.module in TYPING_MODULES:
                return None
            if len(parts) == 1:
                return imported
            module = ".".join([imported.module, imported.name, *parts[1:-1]])
            return TypeRef(module, parts[-1])
        if first in self.classes:
            return TypeRef(self.module, ".".join(parts))
        return None

    # Statements.

    def statement(self, node: tree_sitter.Node) -> set[str]:
        """Adds the definitions of a module-level statement; returns their names."""
        decorators = _decorators(node, self.data)
        definition = _definition(node)
        if definition.type == "class_definition":
            return self.class_definition(definition, "", False)
        if definition.type == "function_definition":
            return self.function(definition, "", decorators, False)
        if definition.type == "assignment":
            return self.assignment(definition, "", False)
        return set()

    def add(
        self,
        name: str,
        private: bool = False,
        is_type: bool = False,
        bases: tuple[TypeRef, ...] = (),
        returns: tuple[TypeRef | None, ...] = (),
        value_type: TypeRef | None = None,
        is_field: bool = False,
        reexport_of: TypeRef | None = None,
        parameters: tuple[str, ...] = (),
    ) -> None:
        private = private or self.private or _private(name.split(SEPARATOR)[0])
        self.found.append(
            Definition(
                self.module,
                name,
                is_type=is_type,
                bases=bases,
                returns=returns,
                value_type=value_type,
                is_field=is_field,
                reexport_of=reexport_of,
                private=private,
                parameters=parameters,
            )
        )

    def class_definition(
        self, node: tree_sitter.Node, prefix: str, private: bool
    ) -> set[str]:
        name_node = _field(node, "name")
        if name_node is None:
            return set()
        name = prefix + self.text(name_node)
        bases: list[TypeRef] = []
        enum = False
        superclasses = _field(node, "superclasses")
        for argument in superclasses.named_children if superclasses else []:
            if argument.type == "keyword_argument":
                continue
            base = self.name(argument)
            if base is None:
                continue
            if base.name.rpartition(SEPARATOR)[2] in ENUMS or (
                base.module == self.module and base.name in self.enums
            ):
                enum = True
                if base.module != self.module:
                    continue
            if base.name not in IGNORED_BASES:
                bases.append(base)
        if enum:
            self.enums.add(name)
        members = self.members(
            node, name, private or _private(self.text(name_node)), enum
        )
        self.add(
            name,
            private=private,
            is_type=True,
            bases=tuple(bases),
            parameters=members,
        )
        return {name}

    def members(
        self, node: tree_sitter.Node, owner: str, private: bool, enum: bool
    ) -> tuple[str, ...]:
        """
        Adds the members of the class `owner`; returns its constructor's
        parameters.
        """
        body = _field(node, "body")
        parameters: tuple[str, ...] = ()
        for statement in _statements(body) if body is not None else []:
            decorators = _decorators(statement, self.data)
            definition = _definition(statement)
            if definition.type == "class_definition":
                self.class_definition(definition, owner + SEPARATOR, private)
            elif definition.type == "function_definition":
                name = _field(definition, "name")
                if name is not None and self.text(name) in ("__init__", "__new__"):
                    found = self.parameters(definition, decorators, method=True)
                    if self.text(name) == "__init__" or not parameters:
                        parameters = found
                    continue
                self.function(definition, owner + SEPARATOR, decorators, private)
            elif definition.type == "assignment":
                self.assignment(definition, owner + SEPARATOR, private, enum)
        return parameters

    def function(
        self,
        node: tree_sitter.Node,
        prefix: str,
        decorators: list[str],
        private: bool,
    ) -> set[str]:
        name_node = _field(node, "name")
        if name_node is None:
            return set()
        short = self.text(name_node)
        owner = prefix[: -len(SEPARATOR)] if prefix else None
        if _dunder(short) or (prefix and _private(short)):
            return set()
        if any(d.endswith((".setter", ".deleter", ".getter")) for d in decorators):
            return set()
        if any(d.rpartition(".")[2] == "overload" for d in decorators):
            self.overloaded.add(prefix + short)
        elif prefix + short in self.overloaded:
            return {prefix + short}
        result = _field(node, "return_type")
        returned = self.ref(result, owner) if result is not None else None
        if prefix and PROPERTIES & set(decorators):
            self.add(
                prefix + short, private=private, value_type=returned, is_field=True
            )
            return {prefix + short}
        parameters = self.parameters(node, decorators, method=bool(prefix))
        returns = (returned,) if result is not None else ()
        self.add(
            prefix + short, private=private, returns=returns, parameters=parameters
        )
        return {prefix + short}

    def parameters(
        self, node: tree_sitter.Node, decorators: list[str], method: bool
    ) -> tuple[str, ...]:
        """
        A function's parameter names in position order; those that can only
        be given by name follow a "*". A method's first parameter (`self`,
        `cls`) is left out, unless it is a static method. Parameters after
        `*args` are left out: extra arguments take their positions.
        """
        names: list[str] = []
        variadic = False
        parameters = _field(node, "parameters")
        for parameter in parameters.named_children if parameters else []:
            kind = parameter.type
            splat = kind == "list_splat_pattern" or (
                kind == "typed_parameter"
                and any(
                    c.type == "list_splat_pattern" for c in parameter.named_children
                )
            )
            if splat or kind == "keyword_separator":
                variadic = variadic or ("*" not in names and splat)
                names.append("*")
                continue
            if (
                kind == "dictionary_splat_pattern"
                or kind == "positional_separator"
                or (
                    kind == "typed_parameter"
                    and any(
                        c.type == "dictionary_splat_pattern"
                        for c in parameter.named_children
                    )
                )
            ):
                continue
            name = parameter if kind == "identifier" else _field(parameter, "name")
            if name is None:
                name = next(
                    (c for c in parameter.named_children if c.type == "identifier"),
                    None,
                )
            if name is not None:
                names.append(self.text(name))
        if method and "staticmethod" not in decorators and names and names[0] != "*":
            names.pop(0)
        if "*" in names:
            # Only the first `*` (or `*args`) separates.
            index = names.index("*")
            after = [] if variadic else [n for n in names[index + 1 :] if n != "*"]
            names = [*names[: index + 1], *after]
        while names and names[-1] == "*":
            names.pop()
        return tuple(names)

    def assignment(
        self, node: tree_sitter.Node, prefix: str, private: bool, enum: bool = False
    ) -> set[str]:
        left = _field(node, "left")
        right = _field(node, "right")
        annotation = _field(node, "type")
        if left is None or left.type != "identifier":
            return set()
        short = self.text(left)
        name = prefix + short
        owner = prefix[: -len(SEPARATOR)] if prefix else None
        if _dunder(short) or (prefix and _private(short)):
            return set()
        if (
            annotation is not None
            and self.text(annotation).rpartition(".")[2] == "TypeAlias"
        ):
            return set()
        if enum and owner is not None:
            if annotation is None and right is not None:
                # A member of the enumeration.
                self.add(name, private=private, value_type=TypeRef(self.module, owner))
                return {name}
            return set()
        declared = self.ref(annotation, owner) if annotation is not None else None
        if prefix:
            if declared is None and right is not None:
                declared = self.constructed(right)
            # `PEM: ClassVar[Encoding]` or `X25519: KEM` in `class KEM`: a
            # named instance of the class, like an enum member.
            member = annotation is not None and declared == TypeRef(
                self.module, owner or ""
            )
            self.add(name, private=private, value_type=declared, is_field=not member)
            return {name}
        if declared is not None:
            self.add(name, value_type=declared)
            return {name}
        if right is not None and right.type in ("identifier", "attribute"):
            target = self.name(right)
            if target is not None and target.module == self.module:
                enum_owner = target.name.rpartition(SEPARATOR)[0]
                if enum_owner in self.enums:
                    # `CERT_NONE: Final = VerifyMode.CERT_NONE`.
                    self.add(name, value_type=TypeRef(self.module, enum_owner))
                    return {name}
            elif right.type == "identifier" and self.text(right) not in self.imports:
                target = TypeRef(self.module, self.text(right))
            if target is not None:
                self.add(name, reexport_of=target)
                return {name}
        if annotation is not None or (right is not None and self.constructed(right)):
            self.add(name, value_type=self.constructed(right) if right else None)
            return {name}
        return set()

    def head(self, annotation: tree_sitter.Node) -> str:
        """The name of a generic annotation's type: `ClassVar` in `t.ClassVar[X]`."""
        node: tree_sitter.Node | None = annotation
        while node is not None and node.type == "type":
            node = node.named_children[0] if node.named_children else None
        if node is None or node.type not in ("generic_type", "subscript"):
            return ""
        head = _field(node, "type" if node.type == "generic_type" else "value")
        return "" if head is None else self.text(head).rpartition(".")[2]

    def constructed(self, node: tree_sitter.Node) -> TypeRef | None:
        """The type of a value written as a call of a class: `X = Backend()`."""
        if node.type != "call" or (function := _field(node, "function")) is None:
            return None
        if function.type not in ("identifier", "attribute"):
            return None
        target = self.name(function)
        if target is None or (
            target.module == self.module and target.name not in self.classes
        ):
            return None
        return target


def _statements(node: tree_sitter.Node) -> Iterator[tree_sitter.Node]:
    """
    The statements of a module or class body, those in every branch of
    `if` and `try` statements included.
    """
    pending = list(reversed(node.named_children))
    while pending:
        current = pending.pop()
        if current.type in ("if_statement", "try_statement"):
            blocks: list[tree_sitter.Node] = []
            for child in current.named_children:
                if child.type == "block":
                    blocks.append(child)
                elif child.type in (
                    "elif_clause",
                    "else_clause",
                    "except_clause",
                    "except_group_clause",
                    "finally_clause",
                ):
                    blocks.extend(c for c in child.named_children if c.type == "block")
            for block in reversed(blocks):
                pending.extend(reversed(block.named_children))
        elif current.type == "block":
            pending.extend(reversed(current.named_children))
        else:
            yield current


def _definition(node: tree_sitter.Node) -> tree_sitter.Node:
    while node.type == "decorated_definition":
        definition = _field(node, "definition")
        if definition is None:
            break
        node = definition
    return node


def _decorators(node: tree_sitter.Node, data: bytes) -> list[str]:
    """The names a definition's decorators call: `property`, `x.setter`."""
    names: list[str] = []
    while node.type == "decorated_definition":
        for decorator in node.named_children:
            if decorator.type == "decorator" and decorator.named_children:
                expression = decorator.named_children[0]
                if expression.type == "call" and (f := _field(expression, "function")):
                    expression = f
                names.append(node_text(data, expression))
        definition = _field(node, "definition")
        if definition is None:
            break
        node = definition
    return names


def _union_members(node: tree_sitter.Node) -> list[tree_sitter.Node]:
    members: list[tree_sitter.Node] = []
    pending = [node]
    while pending:
        current = pending.pop()
        operator = (
            _field(current, "operator") if current.type == "binary_operator" else None
        )
        if current.type == "type" and current.named_children:
            pending.append(current.named_children[0])
        elif current.type == "union_type" or (
            operator is not None and operator.type == "|"
        ):
            pending.extend(reversed(current.named_children))
        else:
            members.append(current)
    return members
