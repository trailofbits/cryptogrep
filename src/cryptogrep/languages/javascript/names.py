"""
Names in JavaScript and TypeScript code: module specifiers, the names that
declarations and patterns bind, and the names that code assigns.
"""

from __future__ import annotations

from collections.abc import Iterator

import tree_sitter

from cryptogrep.languages.javascript.literals import decode_escapes, string_value

from ...treesitter import node_text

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


def name_text(data: bytes, node: tree_sitter.Node) -> str:
    """Use the same identifier spelling when collecting and resolving bindings."""
    text = node_text(data, node)
    if "\\" in text and node.type in (
        "identifier",
        "shorthand_property_identifier",
        "shorthand_property_identifier_pattern",
        "type_identifier",
    ):
        return decode_escapes(text) or text
    return text


def pattern_names(node: tree_sitter.Node | None, data: bytes) -> list[str]:
    """The names a binding pattern binds: `a`, `{ a, b: c }`, `[a, ...b]`."""
    names: list[str] = []
    pending = [] if node is None else [node]
    while pending:
        current = pending.pop()
        kind = current.type
        if kind in ("identifier", "undefined", "shorthand_property_identifier_pattern"):
            names.append(name_text(data, current))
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
    if node.type in ("identifier", "undefined"):
        return [name_text(data, node)]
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
                names.add(name_text(data, name))
                if kind in CLASSES:
                    names.add(TYPE + name_text(data, name))
        elif kind in TYPE_DECLARATIONS:
            if (name := node.child_by_field_name("name")) is not None:
                names.add(TYPE + name_text(data, name))
                if kind == "enum_declaration":
                    names.add(name_text(data, name))
        elif kind == "import_alias" and node.named_children:
            names.add(name_text(data, node.named_children[0]))
        elif kind == "expression_statement" and node.named_children:
            # A TypeScript namespace, `namespace N { … }`.
            inner = node.named_children[0]
            if inner.type == "internal_module":
                if (name := inner.child_by_field_name("name")) is not None:
                    names.add(name_text(data, name))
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
                names.add(name_text(data, clause.named_children[0]))
            if clause.type != "import_clause":
                continue
            for part in clause.named_children:
                if part.type == "identifier":
                    names.add(name_text(data, part))
                elif part.type == "namespace_import" and part.named_children:
                    names.add(name_text(data, part.named_children[-1]))
                elif part.type == "named_imports":
                    for item in part.named_children:
                        if item.type != "import_specifier":
                            continue
                        bound = item.child_by_field_name(
                            "alias"
                        ) or item.child_by_field_name("name")
                        if bound is not None:
                            names.add(name_text(data, bound))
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


def function_names(
    parameters: tree_sitter.Node | None, body: list[tree_sitter.Node], data: bytes
) -> set[str]:
    """The names a function binds itself: parameters, `var`s and its body's."""
    return (
        set(parameter_names(parameters, data))
        | var_names(body, data)
        | block_names(body, data)
    )


def _parameters(node: tree_sitter.Node) -> tree_sitter.Node | None:
    return node.child_by_field_name("parameters") or node.child_by_field_name(
        "parameter"
    )


def _declarations(node: tree_sitter.Node, data: bytes) -> set[str]:
    """Parameters are visible in defaults. Body declarations start at the block."""
    if node.type in FUNCTIONS:
        return set(parameter_names(_parameters(node), data))
    if node.type == "statement_block":
        statements = node.named_children
        names = block_names(statements, data)
        parent = node.parent
        if parent is not None and parent.type in FUNCTIONS:
            if variables := var_names(statements, data):
                names |= variables - set(parameter_names(_parameters(parent), data))
        return names
    if node.type == "catch_clause":
        return set(pattern_names(node.child_by_field_name("parameter"), data))
    if node.type == "for_statement":
        return block_names(node.named_children, data)
    if node.type == "for_in_statement" and node.child_by_field_name("kind"):
        return set(pattern_names(node.child_by_field_name("left"), data))
    return set()


_SCOPES = FUNCTIONS | {
    "statement_block",
    "catch_clause",
    "for_statement",
    "for_in_statement",
}
_EFFECTS = frozenset(
    {
        "assignment_expression",
        "augmented_assignment_expression",
        "update_expression",
        "for_in_statement",
        "unary_expression",
        "call_expression",
        "variable_declarator",
        "assignment_pattern",
    }
)


def _scope_events(nodes: list[tree_sitter.Node]) -> Iterator[tree_sitter.Node]:
    """Traverse all children, yielding only scope boundaries and possible writes."""
    pending = list(reversed(nodes))
    while pending:
        node = pending.pop()
        kind = node.type
        if kind in _SCOPES or kind in _EFFECTS:
            yield node
        if node.named_child_count:
            pending.extend(reversed(node.named_children))


def _scoped_nodes(
    nodes: list[tree_sitter.Node], data: bytes
) -> Iterator[tuple[tree_sitter.Node, dict[str, int]]]:
    """Visit writes and alias sources with each local mapped to its declaring scope."""
    visible: dict[str, int] = {}
    scopes: list[tuple[int, dict[str, int | None]]] = []
    for node in _scope_events(nodes):
        while scopes and scopes[-1][0] <= node.start_byte:
            _, previous = scopes.pop()
            for name, binding in previous.items():
                if binding is None:
                    del visible[name]
                else:
                    visible[name] = binding
        if node.type in _SCOPES and (names := _declarations(node, data)):
            scopes.append((node.end_byte, {name: visible.get(name) for name in names}))
            visible.update(dict.fromkeys(names, node.start_byte))
        if node.type in _EFFECTS:
            yield node, visible


def _sources(node: tree_sitter.Node, data: bytes) -> Iterator[str]:
    """Names whose objects the expression can return."""
    pending = [node]
    while pending:
        value = pending.pop()
        if value.type == "identifier":
            yield name_text(data, value)
        elif value.type in ("parenthesized_expression", "non_null_expression"):
            pending.extend(value.named_children)
        elif value.type == "ternary_expression":
            for field in ("consequence", "alternative"):
                if (branch := value.child_by_field_name(field)) is not None:
                    pending.append(branch)


def _aliases(node: tree_sitter.Node, data: bytes) -> Iterator[tuple[str, str]]:
    if node.type == "variable_declarator":
        target = node.child_by_field_name("name")
        value = node.child_by_field_name("value")
    elif node.type in ("assignment_pattern", "assignment_expression"):
        target = node.child_by_field_name("left")
        value = node.child_by_field_name("right")
    else:
        return
    if value is not None:
        for source in _sources(value, data):
            for name in pattern_names(target, data):
                yield name, source


# None denotes a binding outside the nested code.
_Binding = tuple[str, int | None]


def _outer_objects(
    writes: set[_Binding], sources: dict[_Binding, set[_Binding]]
) -> set[str]:
    """Trace possible aliases backwards from each mutation, including cycles."""
    pending = list(writes)
    while pending:
        for source in sources.get(pending.pop(), ()):
            if source not in writes:
                writes.add(source)
                pending.append(source)
    return {name for name, scope in writes if scope is None}


def _closure_mutations(
    node: tree_sitter.Node, visible: dict[str, int], data: bytes
) -> Iterator[_Binding]:
    if name := _mutated(node, data):
        yield name, visible.get(name)
    if node.type != "call_expression":
        return
    # A local callback may mutate the objects it receives, even when its
    # parameters shadow the names used at the call.
    function = node.child_by_field_name("function")
    arguments = node.child_by_field_name("arguments")
    if function is None or function.type != "identifier" or arguments is None:
        return
    if name_text(data, function) in visible:
        for argument in arguments.named_children:
            for name in _sources(argument, data):
                yield name, visible.get(name)


def write_effects(
    nodes: list[tree_sitter.Node], data: bytes, *, include_immediate: bool = False
) -> tuple[frozenset[str], frozenset[str]]:
    """Find outer bindings reassigned or mutated by closures or loop iterations."""
    assigned: set[str] = set()
    mutated: set[_Binding] = set()
    sources: dict[_Binding, set[_Binding]] = {}
    nested = []
    for node in within_scope(nodes):
        if node.type in FUNCTIONS or node.type in CLASSES:
            nested.append(node)
        elif include_immediate:
            assigned.update(_assigned(node, data))
            if name := _mutated(node, data):
                mutated.add((name, None))

    for node, visible in _scoped_nodes(nested, data):
        assigned.update(name for name in _assigned(node, data) if name not in visible)
        mutated.update(_closure_mutations(node, visible, data))
        for target, source in _aliases(node, data):
            binding = (target, visible.get(target))
            sources.setdefault(binding, set()).add((source, visible.get(source)))
    return frozenset(assigned), frozenset(_outer_objects(mutated, sources))


def _assigned(node: tree_sitter.Node, data: bytes) -> list[str]:
    kind = node.type
    if kind in ("assignment_expression", "augmented_assignment_expression"):
        target = node.child_by_field_name("left")
    elif kind == "update_expression":
        target = node.child_by_field_name("argument")
    elif kind == "for_in_statement" and node.child_by_field_name("kind") is None:
        target = node.child_by_field_name("left")
    else:
        return []
    while target is not None and target.type in (
        "parenthesized_expression",
        "non_null_expression",
    ):
        target = target.named_child(0)
    return pattern_names(target, data)


def _mutation_target(node: tree_sitter.Node, data: bytes) -> tree_sitter.Node | None:
    """Find the object changed by a known mutating method or Object.assign."""
    function = node.child_by_field_name("function")
    arguments = node.child_by_field_name("arguments")
    if function is None or function.type != "member_expression":
        return None
    method = function.child_by_field_name("property")
    owner = function.child_by_field_name("object")
    name = name_text(data, method) if method is not None else ""
    if name in MUTATORS:
        return function
    if (
        name in ("assign", "defineProperty", "defineProperties", "setPrototypeOf")
        and owner is not None
        and name_text(data, owner) in ("Object", "Reflect")
        and arguments is not None
        and arguments.named_children
        and arguments.named_children[0].type == "identifier"
    ):
        return arguments.named_children[0]
    return None


def _mutated(node: tree_sitter.Node, data: bytes) -> str | None:
    """The base of a member write, deletion or known mutating call."""
    kind = node.type
    if kind in ("assignment_expression", "augmented_assignment_expression"):
        target = node.child_by_field_name("left")
    elif kind == "update_expression":
        target = node.child_by_field_name("argument")
    elif (
        kind == "unary_expression"
        and node.children
        and node.children[0].type == "delete"
    ):
        target = node.child_by_field_name("argument")
    elif kind == "call_expression":
        target = _mutation_target(node, data)
        if target is not None and target.type == "identifier":
            return name_text(data, target)
    else:
        return None
    return _base(target, data)


def _base(node: tree_sitter.Node | None, data: bytes) -> str | None:
    while node is not None and node.type in (
        "member_expression",
        "subscript_expression",
        "parenthesized_expression",
        "non_null_expression",
    ):
        if node.type in ("member_expression", "subscript_expression"):
            node = node.child_by_field_name("object")
        else:
            node = node.named_child(0)
        if node is not None and node.type == "identifier":
            return name_text(data, node)
    return None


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
