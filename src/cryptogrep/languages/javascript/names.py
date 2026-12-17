"""
Names in JavaScript and TypeScript code: module specifiers, the names that
declarations and patterns bind, and the names that code assigns.
"""

from __future__ import annotations

from collections.abc import Iterator

import tree_sitter

from ...treesitter import node_text
from .literals import string_value

# Code that runs in a scope of its own, later than the code around it.
FUNCTIONS = frozenset(
    {
        "function_declaration",
        "generator_function_declaration",
        "function_expression",
        "function",
        "generator_function",
        "arrow_function",
        "method_definition",
    }
)
CLASSES = frozenset({"class_declaration", "abstract_class_declaration", "class"})
# Declarations of TypeScript types, which live apart from values: a type
# `T` is bound as `#T`.
TYPE_DECLARATIONS = frozenset(
    {"type_alias_declaration", "interface_declaration", "enum_declaration"}
)
TYPE = "#"
# Statements that contain other statements, which `var` declarations in
# them belong to the enclosing function.
NESTING = frozenset(
    {
        "statement_block",
        "if_statement",
        "else_clause",
        "for_statement",
        "for_in_statement",
        "while_statement",
        "do_statement",
        "try_statement",
        "catch_clause",
        "finally_clause",
        "switch_statement",
        "switch_body",
        "switch_case",
        "switch_default",
        "labeled_statement",
        "with_statement",
        "export_statement",
    }
)


def specifier(node: tree_sitter.Node | None, data: bytes) -> str | None:
    """The module specifier a string literal names, if it is one."""
    if node is None or node.type not in ("string", "template_string"):
        return None
    if any(child.type == "template_substitution" for child in node.named_children):
        return None
    return string_value(node_text(data, node))


def is_relative(specifier: str) -> bool:
    """Whether a specifier names a file of the project rather than a package."""
    return specifier.startswith(("./", "../", "/")) or specifier in (".", "..")


def pattern_names(node: tree_sitter.Node | None, data: bytes) -> list[str]:
    """The names a binding pattern binds: `a`, `{ a, b: c }`, `[a, ...b]`."""
    names: list[str] = []
    pending = [] if node is None else [node]
    while pending:
        current = pending.pop()
        kind = current.type
        if kind in ("identifier", "shorthand_property_identifier_pattern"):
            names.append(node_text(data, current))
        elif kind == "pair_pattern":
            if (value := current.child_by_field_name("value")) is not None:
                pending.append(value)
        elif kind in ("object_assignment_pattern", "assignment_pattern"):
            if (left := current.child_by_field_name("left")) is not None:
                pending.append(left)
        elif kind in ("object_pattern", "array_pattern", "rest_pattern"):
            pending.extend(reversed(current.named_children))
        elif kind in ("required_parameter", "optional_parameter"):
            if (pattern := current.child_by_field_name("pattern")) is not None:
                pending.append(pattern)
    return names


def declarator_names(node: tree_sitter.Node, data: bytes) -> list[str]:
    """The names a `var`, `let` or `const` declaration binds."""
    return [
        name
        for declarator in node.named_children
        if declarator.type == "variable_declarator"
        for name in pattern_names(declarator.child_by_field_name("name"), data)
    ]


def parameter_names(node: tree_sitter.Node | None, data: bytes) -> list[str]:
    """The names a parameter list binds, or an arrow function's one parameter."""
    if node is None:
        return []
    if node.type == "identifier":
        return [node_text(data, node)]
    return [
        name
        for parameter in node.named_children
        for name in pattern_names(parameter, data)
    ]


def _unwrapped(node: tree_sitter.Node) -> tree_sitter.Node:
    """A declaration without the `export` or `declare` around it."""
    if node.type == "export_statement":
        declaration = node.child_by_field_name("declaration")
        if declaration is not None:
            node = declaration
    if node.type == "ambient_declaration" and node.named_children:
        return node.named_children[0]
    return node


def block_names(nodes: list[tree_sitter.Node], data: bytes) -> set[str]:
    """
    The names that statements bind in the block they are in: `let`, `const`,
    classes and functions, and TypeScript types (as `#T`), enums and
    namespaces.
    """
    names: set[str] = set()
    for statement in nodes:
        node = _unwrapped(statement)
        kind = node.type
        if kind == "lexical_declaration":
            names.update(declarator_names(node, data))
        elif kind in CLASSES or kind in (
            "function_declaration",
            "generator_function_declaration",
            "function_signature",
        ):
            if (name := node.child_by_field_name("name")) is not None:
                names.add(node_text(data, name))
                if kind in CLASSES:
                    names.add(TYPE + node_text(data, name))
        elif kind in TYPE_DECLARATIONS:
            if (name := node.child_by_field_name("name")) is not None:
                names.add(TYPE + node_text(data, name))
                if kind == "enum_declaration":
                    names.add(node_text(data, name))
        elif kind == "import_alias" and node.named_children:
            names.add(node_text(data, node.named_children[0]))
        elif kind == "expression_statement" and node.named_children:
            # A TypeScript namespace, `namespace N { … }`.
            inner = node.named_children[0]
            if inner.type == "internal_module":
                if (name := inner.child_by_field_name("name")) is not None:
                    names.add(node_text(data, name))
    return names


def var_names(nodes: list[tree_sitter.Node], data: bytes) -> set[str]:
    """
    The names that `var` declarations in `nodes` bind in their function,
    also in nested blocks, `for` loops and `switch` cases.
    """
    names: set[str] = set()
    pending = list(nodes)
    while pending:
        node = pending.pop()
        kind = node.type
        if kind == "variable_declaration":
            names.update(declarator_names(node, data))
        elif kind == "for_in_statement":
            declared = node.child_by_field_name("kind")
            if declared is not None and declared.type == "var":
                names.update(pattern_names(node.child_by_field_name("left"), data))
            pending.extend(node.named_children)
        elif kind in NESTING or kind == "ambient_declaration":
            pending.extend(node.named_children)
        elif kind == "for_statement":
            pending.extend(node.named_children)
    return names


def import_names(nodes: list[tree_sitter.Node], data: bytes) -> set[str]:
    """The names that the `import` declarations of a module bind."""
    names: set[str] = set()
    for node in nodes:
        if node.type != "import_statement":
            continue
        for clause in node.named_children:
            if clause.type == "import_require_clause" and clause.named_children:
                names.add(node_text(data, clause.named_children[0]))
            if clause.type != "import_clause":
                continue
            for part in clause.named_children:
                if part.type == "identifier":
                    names.add(node_text(data, part))
                elif part.type == "namespace_import" and part.named_children:
                    names.add(node_text(data, part.named_children[-1]))
                elif part.type == "named_imports":
                    for item in part.named_children:
                        if item.type != "import_specifier":
                            continue
                        bound = item.child_by_field_name(
                            "alias"
                        ) or item.child_by_field_name("name")
                        if bound is not None:
                            names.add(node_text(data, bound))
    return names


def within_scope(nodes: list[tree_sitter.Node]) -> Iterator[tree_sitter.Node]:
    """The nodes under `nodes`, not descending into functions and classes."""
    pending = list(reversed(nodes))
    while pending:
        node = pending.pop()
        yield node
        if node.type in FUNCTIONS or node.type in CLASSES:
            continue
        pending.extend(reversed(node.named_children))


def everything(nodes: list[tree_sitter.Node]) -> Iterator[tree_sitter.Node]:
    """Every node under `nodes`."""
    pending = list(reversed(nodes))
    while pending:
        node = pending.pop()
        yield node
        pending.extend(reversed(node.named_children))


def assigned_names(nodes: list[tree_sitter.Node], data: bytes) -> set[str]:
    """
    The names that code under `nodes` assigns (`x = …`, `x += …`, `x++`,
    destructuring assignments, `for (x of …)`), nested functions included.
    """
    names: set[str] = set()
    for node in everything(nodes):
        kind = node.type
        target: tree_sitter.Node | None = None
        if kind in ("assignment_expression", "augmented_assignment_expression"):
            target = node.child_by_field_name("left")
        elif kind == "update_expression":
            target = node.child_by_field_name("argument")
        elif kind == "for_in_statement" and node.child_by_field_name("kind") is None:
            target = node.child_by_field_name("left")
        if target is None:
            continue
        while target.type in ("parenthesized_expression", "non_null_expression"):
            if not target.named_children:
                break
            target = target.named_children[0]
        if target.type == "identifier":
            names.add(node_text(data, target))
        elif target.type in ("object_pattern", "array_pattern"):
            names.update(pattern_names(target, data))
    return names


def function_names(
    parameters: tree_sitter.Node | None, body: list[tree_sitter.Node], data: bytes
) -> set[str]:
    """The names a function binds itself: parameters, `var`s and its body's."""
    return (
        set(parameter_names(parameters, data))
        | var_names(body, data)
        | block_names(body, data)
    )


def captured_names(nodes: list[tree_sitter.Node], data: bytes) -> set[str]:
    """
    The names that functions nested in `nodes` assign without declaring them
    themselves: they may be names of the code around them, which such a
    function changes whenever it runs.
    """
    names: set[str] = set()
    for node in within_scope(nodes):
        if node.type in FUNCTIONS:
            body = node.child_by_field_name("body")
            statements = [] if body is None else _statements(body)
            own = function_names(_parameters(node), statements, data)
            names |= assigned_names(statements, data) - own
        elif node.type in CLASSES and (body := node.child_by_field_name("body")):
            names |= captured_names(body.named_children, data)
            for member in body.named_children:
                if member.type in FUNCTIONS:
                    names |= captured_names([member], data)
    return names


def _parameters(node: tree_sitter.Node) -> tree_sitter.Node | None:
    return node.child_by_field_name("parameters") or node.child_by_field_name(
        "parameter"
    )


def _statements(body: tree_sitter.Node) -> list[tree_sitter.Node]:
    return body.named_children if body.type == "statement_block" else [body]


def mutated_names(
    nodes: list[tree_sitter.Node], data: bytes
) -> tuple[frozenset[str], frozenset[str]]:
    """Find mutations in this scope and in deferred code in a single walk."""
    nested: list[tree_sitter.Node] = []

    def immediate() -> Iterator[tree_sitter.Node]:
        for node in within_scope(nodes):
            if node.type in FUNCTIONS or node.type in CLASSES:
                nested.append(node)
            else:
                yield node

    direct = _mutations(immediate(), data)
    deferred = _mutations(everything(nested), data)
    return frozenset(direct | deferred), frozenset(deferred)


def _mutation_target(node: tree_sitter.Node, data: bytes) -> tree_sitter.Node | None:
    """Find the object changed by a known mutating method or Object.assign."""
    function = node.child_by_field_name("function")
    arguments = node.child_by_field_name("arguments")
    if function is None or function.type != "member_expression":
        return None
    method = function.child_by_field_name("property")
    owner = function.child_by_field_name("object")
    name = node_text(data, method) if method is not None else ""
    if name in MUTATORS:
        return function
    if (
        name in ("assign", "defineProperty", "defineProperties", "setPrototypeOf")
        and owner is not None
        and node_text(data, owner) in ("Object", "Reflect")
        and arguments is not None
        and arguments.named_children
        and arguments.named_children[0].type == "identifier"
    ):
        return arguments.named_children[0]
    return None


def _add_base(names: set[str], data: bytes, node: tree_sitter.Node | None) -> None:
    while node is not None and node.type in (
        "member_expression",
        "subscript_expression",
        "parenthesized_expression",
        "non_null_expression",
    ):
        if node.type in ("member_expression", "subscript_expression"):
            node = node.child_by_field_name("object")
        else:
            node = node.named_children[0] if node.named_children else None
        if node is not None and node.type == "identifier":
            names.add(node_text(data, node))
            return


def _mutations(nodes: Iterator[tree_sitter.Node], data: bytes) -> set[str]:
    """
    The names whose arrays or objects code under `nodes` may change, nested functions
    included: `o.x = …`, `o[k] = …`, `o.x += …`, `o.x++`, `delete o.x`,
    `Object.assign(o, …)`, and calls of array methods that change the array
    (`o.push(…)`).
    """
    names: set[str] = set()

    for node in nodes:
        kind = node.type
        if kind in ("assignment_expression", "augmented_assignment_expression"):
            _add_base(names, data, node.child_by_field_name("left"))
        elif kind == "update_expression":
            _add_base(names, data, node.child_by_field_name("argument"))
        elif (
            kind == "unary_expression"
            and node.children
            and node.children[0].type == "delete"
        ):
            _add_base(names, data, node.child_by_field_name("argument"))
        elif kind == "call_expression":
            target = _mutation_target(node, data)
            if target is not None:
                if target.type == "identifier":
                    names.add(node_text(data, target))
                else:
                    _add_base(names, data, target)
    return names


# Methods that change the array they are called on.
MUTATORS = frozenset(
    {
        "push",
        "pop",
        "shift",
        "unshift",
        "splice",
        "sort",
        "reverse",
        "fill",
        "copyWithin",
    }
)
