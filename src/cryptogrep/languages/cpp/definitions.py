"""What C and C++ headers declare, for building catalogs."""

from __future__ import annotations

import re

import tree_sitter

from ...model import Definition, TypeRef
from ...treesitter import node_text
from .literals import c_int, c_string
from .names import (
    SMART_POINTERS,
    declared_name,
    function_name,
    inner,
    qualified_name,
    returns_directly,
    template_argument,
)

IDENTIFIER = re.compile(r"[A-Za-z_]\w*")
# The tokens of a macro body that can be a constant.
TOKEN = re.compile(
    r"""\s+
    |(?P<string>(?:L|u8|u|U)?"(?:[^"\\\n]|\\.)*")
    |(?P<number>(?:0[xX][0-9a-fA-F]+|0[bB][01]+|[0-9]+)[uUlLzZ]*)
    |(?P<name>[A-Za-z_]\w*)
    |(?P<operator><<|>>|[|&^+\-~*])
    |(?P<open>\()
    |(?P<close>\))""",
    re.VERBOSE,
)
# Tokens that can start an operand, after a cast or after an operator: the
# kinds above, and `~` for operators.
OPERAND_STARTS = frozenset({"number", "name", "open", "~"})
TYPE_SPECIFIERS = frozenset(
    {"class_specifier", "struct_specifier", "union_specifier", "enum_specifier"}
)
# Nodes whose declarations count as the enclosing scope's: `#if` branches,
# `extern "C" { ... }` and the parts of a file tree-sitter cannot parse.
CONTAINERS = frozenset(
    {
        "preproc_if",
        "preproc_ifdef",
        "preproc_else",
        "preproc_elif",
        "preproc_elifdef",
        "linkage_specification",
        "declaration_list",
        "ERROR",
    }
)


class Definitions:
    """
    The definitions in one header, `module`: functions (declared or
    defined) with their result types, variables, typedefs, the fields of
    typedef'd structs (`KEY::rounds`), function-like macros, and
    object-like macros defined as another name (aliases, e.g.
    `#define EVP_MD_size EVP_MD_get_size`). Object-like macros defined as a
    literal and enum values are constants, which `build` lists only when
    asked to. Declarations in every branch of `#if` and in `extern "C"`
    blocks count.

    With `cpp`, also C++ declarations: names are qualified by their
    namespaces and classes (`Botan::HashFunction::create`; inline
    namespaces add nothing, anonymous ones are skipped), classes, structs,
    enums and `using` aliases are types (the values of an `enum class` are
    qualified by its name, `E::A`), classes list their public bases,
    methods and data members, and a method that returns a
    `std::unique_ptr<T>` or `std::shared_ptr<T>` is recorded as returning
    `T`. Constructors, destructors and operators are not listed.

    Types are referred to by name as written, with an empty module, since
    C and C++ name types, not files; `build` resolves the names.
    """

    def __init__(self, data: bytes, module: str, cpp: bool = False) -> None:
        self.data = data
        self.module = module
        self.cpp = cpp
        self.found: list[Definition] = []

    def text(self, node: tree_sitter.Node) -> str:
        return node_text(self.data, node)

    def add(
        self,
        name: str,
        *,
        is_type: bool = False,
        bases: tuple[TypeRef, ...] = (),
        returns: tuple[TypeRef | None, ...] = (),
        value_type: TypeRef | None = None,
        is_field: bool = False,
        alias_of: str | None = None,
        is_constant: bool = False,
        value: str | int | None = None,
        constant_of: tuple[str, ...] = (),
    ) -> None:
        self.found.append(
            Definition(
                self.module,
                name,
                is_type=is_type,
                bases=bases,
                returns=returns,
                value_type=value_type,
                is_field=is_field,
                alias_of=alias_of,
                is_constant=is_constant,
                value=value,
                constant_of=constant_of,
            )
        )

    def translation_unit(self, root: tree_sitter.Node) -> list[Definition]:
        self.scope(root, "")
        return self.found

    def scope(self, node: tree_sitter.Node, prefix: str) -> None:
        """The declarations in a file, namespace or other container."""
        for child in node.named_children:
            if child.type == "declaration":
                self.declaration(child, prefix)
            elif child.type == "function_definition":
                self.function(child, child.child_by_field_name("declarator"), prefix)
            elif child.type == "type_definition":
                self.type_definition(child, prefix)
            elif child.type == "preproc_function_def":
                self.add(self.text(child.child_by_field_name("name") or child))
            elif child.type == "preproc_def":
                self.object_macro(child)
            elif child.type == "namespace_definition":
                self.namespace(child, prefix)
            elif child.type == "template_declaration":
                self.scope(child, prefix)
            elif child.type in TYPE_SPECIFIERS:
                self.type_specifier(child, prefix)
            elif child.type == "alias_declaration":
                self.alias(child, prefix)
            elif child.type in CONTAINERS:
                self.scope(child, prefix)

    def namespace(self, node: tree_sitter.Node, prefix: str) -> None:
        body = node.child_by_field_name("body")
        name = node.child_by_field_name("name")
        if body is None or name is None:
            return  # anonymous namespaces are internal to the file
        if not any(child.type == "inline" for child in node.children):
            prefix = f"{prefix}{''.join(self.text(name).split())}::"
        self.scope(body, prefix)

    def type_ref(self, node: tree_sitter.Node | None) -> TypeRef | None:
        """The type a type specifier names, if it is a type name."""
        if node is None:
            return None
        if node.type == "type_identifier":
            return TypeRef("", self.text(node))
        if self.cpp and node.type in ("qualified_identifier", "template_type"):
            name = qualified_name(self.data, node)
            # A leading `::` names the global namespace.
            glob = "::" if self.text(node).lstrip().startswith("::") else ""
            return TypeRef("", glob + name)
        return None

    def result_ref(self, node: tree_sitter.Node | None) -> TypeRef | None:
        """The type a function returns: the pointee of a smart pointer."""
        ref = self.type_ref(node)
        if ref is not None and ref.name in SMART_POINTERS and node is not None:
            return self.type_ref(template_argument(node))
        return ref

    def declaration(self, node: tree_sitter.Node, prefix: str) -> None:
        specifier = node.child_by_field_name("type")
        if specifier is not None and specifier.type in TYPE_SPECIFIERS:
            self.type_specifier(specifier, prefix)
        # Headers declare variables `extern`; other declarations of
        # variables are definitions, or functions that a grammar misparsed.
        external = any(
            child.type == "storage_class_specifier" and self.text(child) == "extern"
            for child in node.children
        )
        for declarator in node.children_by_field_name("declarator"):
            if function_name(declarator) is not None:
                self.function(node, declarator, prefix)
                continue
            name = inner(declarator)
            if external and name is not None and name.type == "identifier":
                value_type = self.type_ref(specifier)
                self.add(prefix + self.text(name), value_type=value_type)

    def function(
        self, node: tree_sitter.Node, declarator: tree_sitter.Node | None, prefix: str
    ) -> None:
        name = function_name(declarator)
        if name is None or name.type in ("operator_name", "destructor_name"):
            return
        if name.type == "qualified_identifier":
            last = name
            while (inner_name := last.child_by_field_name("name")) is not None:
                last = inner_name
            if last.type in ("operator_name", "destructor_name"):
                return
        result = self.result_ref(node.child_by_field_name("type"))
        returns = (result,) if result and returns_directly(declarator) else ()
        self.add(prefix + qualified_name(self.data, name), returns=returns)

    def type_definition(self, node: tree_sitter.Node, prefix: str) -> None:
        specifier = node.child_by_field_name("type")
        if specifier is not None and specifier.type == "enum_specifier":
            self.type_specifier(specifier, prefix)
        for declarator in node.children_by_field_name("declarator"):
            name = declared_name(declarator)
            if name is None:
                continue
            full = prefix + self.text(name)
            plain = declarator.type == "type_identifier"
            base = self.type_ref(specifier) if plain else None
            self.add(full, is_type=True, bases=(base,) if base else ())
            body = specifier and specifier.child_by_field_name("body")
            if plain and body is not None and body.type == "field_declaration_list":
                self.members(full, body, public=True)

    def alias(self, node: tree_sitter.Node, prefix: str) -> None:
        name = node.child_by_field_name("name")
        target = node.child_by_field_name("type")
        if name is None:
            return
        base = self.type_ref(target and target.child_by_field_name("type"))
        self.add(prefix + self.text(name), is_type=True, bases=(base,) if base else ())

    def type_specifier(self, node: tree_sitter.Node, prefix: str) -> None:
        """
        An enum with a body, or a C++ class, struct or union with a name and
        a body.
        """
        name = node.child_by_field_name("name")
        body = node.child_by_field_name("body")
        if node.type == "enum_specifier" and body is not None:
            self.enum(name, body, prefix, node)
            return
        if not self.cpp or name is None or body is None:
            return
        full = prefix + qualified_name(self.data, name)
        public = node.type != "class_specifier"
        bases: list[TypeRef] = []
        for clause in node.named_children:
            if clause.type != "base_class_clause":
                continue
            inherited = public
            for base in clause.named_children:
                if base.type == "access_specifier":
                    inherited = self.text(base).strip() == "public"
                elif (ref := self.type_ref(base)) is not None and inherited:
                    bases.append(ref)
        self.add(full, is_type=True, bases=tuple(bases))
        self.members(full, body, public)

    def enum(
        self,
        name: tree_sitter.Node | None,
        body: tree_sitter.Node,
        prefix: str,
        node: tree_sitter.Node,
    ) -> None:
        """
        An enum's values, which are constants: in the enclosing scope, or in
        the enum's own for a C++ `enum class`. A named C++ enum is a type.
        """
        if self.cpp and name is not None:
            full = prefix + qualified_name(self.data, name)
            self.add(full, is_type=True)
            if any(child.type in ("class", "struct") for child in node.children):
                prefix = f"{full}::"
        self.enumerators(body, prefix)

    def enumerators(self, body: tree_sitter.Node, prefix: str) -> None:
        for child in body.named_children:
            if child.type == "enumerator":
                name = child.child_by_field_name("name")
                if name is not None:
                    self.add(prefix + self.text(name), is_constant=True)
            elif child.type in CONTAINERS:
                self.enumerators(child, prefix)

    def members(self, owner: str, body: tree_sitter.Node, public: bool) -> None:
        """The public members of a struct or class body."""
        short = owner.rpartition("::")[2]
        prefix = f"{owner}::"
        for member in body.named_children:
            if member.type == "access_specifier":
                public = self.text(member).strip() == "public"
            elif not public:
                continue
            elif member.type == "field_declaration":
                self.field(member, prefix, short)
            elif member.type in ("function_definition", "declaration"):
                declarator = member.child_by_field_name("declarator")
                name = function_name(declarator)
                if name is not None and self.text(name) != short:
                    self.function(member, declarator, prefix)
            elif member.type == "template_declaration":
                self.members(owner, member, public=True)
            elif member.type == "type_definition":
                self.type_definition(member, prefix)
            elif member.type == "alias_declaration":
                self.alias(member, prefix)
            elif member.type in TYPE_SPECIFIERS:
                self.type_specifier(member, prefix)
            elif member.type in CONTAINERS:
                self.members(owner, member, public)

    def field(self, node: tree_sitter.Node, prefix: str, short: str) -> None:
        specifier = node.child_by_field_name("type")
        if specifier is not None and specifier.type in TYPE_SPECIFIERS:
            self.type_specifier(specifier, prefix)
        for declarator in node.children_by_field_name("declarator"):
            if (name := function_name(declarator)) is not None:
                if self.text(name) != short:
                    self.function(node, declarator, prefix)
                continue
            name = declared_name(declarator)
            if name is None:
                continue
            direct = inner(declarator) == name
            value_type = self.type_ref(specifier) if direct else None
            self.add(prefix + self.text(name), is_field=True, value_type=value_type)

    def object_macro(self, node: tree_sitter.Node) -> None:
        name = node.child_by_field_name("name")
        value = node.child_by_field_name("value")
        if name is None or value is None:
            return
        target = self.text(value).strip()
        if IDENTIFIER.fullmatch(target):
            self.add(self.text(name), alias_of=target)
        elif (constant := _constant(target)) is not None:
            literal, names = constant
            self.add(
                self.text(name), is_constant=True, value=literal, constant_of=names
            )


def _constant(body: str) -> tuple[str | int | None, tuple[str, ...]] | None:
    """
    The value and the names of a macro body that is a constant, None if it
    is not one: string literals, which have their text as value; or an
    integer expression of literals, other names (which must be constants
    for the body to be one), operators, parentheses and casts. The value of
    an expression is not computed: only a literal, possibly negative, has a
    value. Names in casts are types, not names the body depends on.
    """
    tokens: list[tuple[str, str]] = []
    position = 0
    while position < len(body):
        match = TOKEN.match(body, position)
        if match is None:
            return None
        position = match.end()
        if (kind := match.lastgroup) is not None:
            # `~` only starts an operand; other operators join two.
            tokens.append(("~" if match.group() == "~" else kind, match.group()))
    strings = [text for kind, text in tokens if kind == "string"]
    if strings:
        if any(kind not in ("string", "open", "close") for kind, _ in tokens):
            return None
        literal = c_string(strings)
        return None if literal is None else (literal, ())
    tokens = _without_casts(tokens)
    depth = 0
    previous = "operator"
    for kind, _ in tokens:
        if kind in OPERAND_STARTS and previous in ("number", "name", "close"):
            return None  # two operands in a row, or a call
        if kind == "open":
            depth += 1
        elif kind == "close":
            depth -= 1
            if depth < 0 or previous in ("open", "operator", "~"):
                return None
        previous = kind
    if depth != 0 or previous in ("operator", "~", "open") or not tokens:
        return None
    names = tuple(dict.fromkeys(text for kind, text in tokens if kind == "name"))
    plain = [(kind, text) for kind, text in tokens if kind not in ("open", "close")]
    literal = None
    if [kind for kind, _ in plain] == ["number"]:
        literal = c_int(plain[0][1])
    elif plain[0][1] == "-" and [kind for kind, _ in plain[1:]] == ["number"]:
        literal = c_int("-" + plain[1][1])
    return literal, names


def _without_casts(tokens: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """
    `tokens` without their casts to a type name, `(psa_algorithm_t)` or
    `(unsigned long *)`: parentheses around names and `*` that an operand
    follows.
    """
    result: list[tuple[str, str]] = []
    index = 0
    while index < len(tokens):
        kind = tokens[index][0]
        if kind == "open":
            end = index + 1
            while end < len(tokens) and tokens[end][0] == "name":
                end += 1
            while end < len(tokens) and tokens[end][1] == "*" and end > index + 1:
                end += 1
            follows = tokens[end + 1][0] if end + 1 < len(tokens) else None
            if (
                end > index + 1
                and end < len(tokens)
                and tokens[end][0] == "close"
                and follows in OPERAND_STARTS
            ):
                index = end + 1
                continue
        result.append(tokens[index])
        index += 1
    return result
