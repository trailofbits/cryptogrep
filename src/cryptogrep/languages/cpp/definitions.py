"""What C and C++ headers declare, for building catalogs."""

from __future__ import annotations

import re

import tree_sitter

from ...model import Definition, TypeRef
from ...treesitter import node_text
from .names import declared_name, function_name, inner, returns_directly

IDENTIFIER = re.compile(r"[A-Za-z_]\w*")


class Definitions:
    """
    The definitions in one header, `module`: functions (declared or
    defined) with their result types, variables, typedefs, the fields of
    typedef'd structs (`KEY::rounds`), function-like macros, and
    object-like macros defined as another name (aliases, e.g.
    `#define EVP_MD_size EVP_MD_get_size`). Other object-like macros are
    constants, which are not listed. Declarations in every branch of `#if`
    and in `extern "C"` blocks count. Types are referred to by name, with
    an empty module, since C and C++ name types, not files; `build`
    resolves the names.
    """

    def __init__(self, data: bytes, module: str) -> None:
        self.data = data
        self.module = module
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
            )
        )

    def translation_unit(self, root: tree_sitter.Node) -> list[Definition]:
        pending = [root]
        while pending:
            node = pending.pop()
            if node.type == "declaration":
                self.declaration(node)
            elif node.type == "function_definition":
                self.function(node, node.child_by_field_name("declarator"))
            elif node.type == "type_definition":
                self.type_definition(node)
            elif node.type == "preproc_function_def":
                self.add(self.text(node.child_by_field_name("name") or node))
            elif node.type == "preproc_def":
                self.object_macro(node)
            else:
                pending.extend(reversed(node.named_children))
        return self.found

    def type_ref(self, node: tree_sitter.Node | None) -> TypeRef | None:
        """The type a type specifier names, if it is a type name."""
        if node is not None and node.type == "type_identifier":
            return TypeRef("", self.text(node))
        return None

    def declaration(self, node: tree_sitter.Node) -> None:
        # Headers declare variables `extern`; other declarations of
        # variables are definitions, or functions that a grammar misparsed.
        external = any(
            child.type == "storage_class_specifier" and self.text(child) == "extern"
            for child in node.children
        )
        for declarator in node.children_by_field_name("declarator"):
            if function_name(declarator) is not None:
                self.function(node, declarator)
                continue
            name = inner(declarator)
            if external and name is not None and name.type == "identifier":
                value_type = self.type_ref(node.child_by_field_name("type"))
                self.add(self.text(name), value_type=value_type)

    def function(
        self, node: tree_sitter.Node, declarator: tree_sitter.Node | None
    ) -> None:
        name = function_name(declarator)
        if name is None:
            return
        result = self.type_ref(node.child_by_field_name("type"))
        returns = (result,) if result and returns_directly(declarator) else ()
        self.add(self.text(name), returns=returns)

    def type_definition(self, node: tree_sitter.Node) -> None:
        specifier = node.child_by_field_name("type")
        for declarator in node.children_by_field_name("declarator"):
            name = declared_name(declarator)
            if name is None:
                continue
            plain = declarator.type == "type_identifier"
            base = self.type_ref(specifier) if plain else None
            self.add(self.text(name), is_type=True, bases=(base,) if base else ())
            body = specifier and specifier.child_by_field_name("body")
            if plain and body is not None:
                self.fields(self.text(name), body)

    def fields(self, owner: str, body: tree_sitter.Node) -> None:
        for field in body.named_children:
            if field.type != "field_declaration":
                continue
            for declarator in field.children_by_field_name("declarator"):
                name = declared_name(declarator)
                if name is None:
                    continue
                direct = inner(declarator) == name
                value_type = self.type_ref(field.child_by_field_name("type"))
                self.add(
                    f"{owner}::{self.text(name)}",
                    is_field=True,
                    value_type=value_type if direct else None,
                )

    def object_macro(self, node: tree_sitter.Node) -> None:
        name = node.child_by_field_name("name")
        value = node.child_by_field_name("value")
        if name is None or value is None:
            return
        target = self.text(value).strip()
        if IDENTIFIER.fullmatch(target):
            self.add(self.text(name), alias_of=target)
