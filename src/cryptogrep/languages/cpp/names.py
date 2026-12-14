"""Names in C and C++ syntax trees."""

from __future__ import annotations

import tree_sitter

from ...treesitter import node_text

# Declarators that wrap the declared name without changing what kind of
# entity it is: `*p`, `(p)`, `p __attribute__((x))`, `&p`.
WRAPPERS = frozenset(
    {
        "pointer_declarator",
        "parenthesized_declarator",
        "attributed_declarator",
        "reference_declarator",
    }
)
# Children of a declarator that can hold the declared name; a
# parenthesized declarator holds it without a field name.
DECLARATORS = frozenset(
    {
        "pointer_declarator",
        "parenthesized_declarator",
        "attributed_declarator",
        "reference_declarator",
        "function_declarator",
        "array_declarator",
        "init_declarator",
        "identifier",
        "type_identifier",
        "field_identifier",
        "qualified_identifier",
    }
)
# Class templates whose values `->` and `*` reach a value of their first
# template argument, so a function that returns one returns that type.
SMART_POINTERS = frozenset({"std::unique_ptr", "std::shared_ptr"})
# Function templates that return a smart pointer to their first argument.
POINTER_FACTORIES = frozenset({"std::make_unique", "std::make_shared"})
NAMES = frozenset(
    {
        "identifier",
        "type_identifier",
        "field_identifier",
        "qualified_identifier",
        "operator_name",
        "destructor_name",
    }
)


def qualified_name(data: bytes, node: tree_sitter.Node) -> str:
    """
    Returns the name in a `qualified_identifier` without template arguments,
    whitespace or a leading global qualifier: `::ns :: f<T>` -> `ns::f`.
    """
    parts: list[str] = []
    current: tree_sitter.Node | None = node
    while current is not None and current.type == "qualified_identifier":
        scope = current.child_by_field_name("scope")
        if scope is not None:
            parts.append(_name(data, scope))
        current = current.child_by_field_name("name")
    if current is not None:
        parts.append(_name(data, current))
    return "::".join(parts)


def _name(data: bytes, node: tree_sitter.Node) -> str:
    """Returns one component of a qualified name."""
    if node.type in ("template_type", "template_function"):
        name = node.child_by_field_name("name")
        return _name(data, name) if name is not None else node_text(data, node)
    if node.type == "dependent_name":
        # `template make<int>` in `ns::template make<int>`.
        return _name(data, node.named_children[0])
    if node.type == "operator_name":
        # `operator <<` -> `operator<<`, but `operator new` keeps its space.
        _, *rest = (node_text(data, child) for child in node.children)
        symbol = "".join(rest)
        return "operator" + (" " if symbol[:1].isalnum() else "") + symbol
    return "".join(node_text(data, node).split())


def inner(declarator: tree_sitter.Node | None) -> tree_sitter.Node | None:
    """
    Returns `declarator` without the wrappers around its name or function
    declarator: `*(f)` -> `f`, `*g(void)` -> `g(void)`.
    """
    while declarator is not None and declarator.type in WRAPPERS:
        declarator = declarator.child_by_field_name("declarator") or next(
            (c for c in declarator.named_children if c.type not in ("attribute",)),
            None,
        )
    return declarator


def declared_name(declarator: tree_sitter.Node | None) -> tree_sitter.Node | None:
    """
    Returns the name a declarator declares, however deeply it is nested:
    `get_closer` in `(*get_closer(const M *m))(U *)`.
    """
    while declarator is not None and declarator.type not in NAMES:
        declarator = declarator.child_by_field_name("declarator") or next(
            (c for c in declarator.named_children if c.type in DECLARATORS), None
        )
    return declarator


def function_name(declarator: tree_sitter.Node | None) -> tree_sitter.Node | None:
    """
    Returns the name declared by `declarator` if it declares a function:
    its name is the declarator of a function declarator, e.g. `f` in
    `*f(void)` and in `(*f(int))(char)`, but not in `(*f)(void)`, a
    pointer to a function.
    """
    current = declarator
    while current is not None:
        if current.type == "function_declarator":
            current = current.child_by_field_name("declarator")
            while current is not None and current.type in (
                "parenthesized_declarator",
                "attributed_declarator",
            ):
                current = current.named_children[0] if current.named_children else None
            if current is not None and current.type in NAMES:
                return current
        elif current.type in WRAPPERS:
            current = current.child_by_field_name("declarator") or next(
                (c for c in current.named_children if c.type != "attribute"), None
            )
        else:
            return None
    return None


def returns_directly(declarator: tree_sitter.Node | None) -> bool:
    """
    Whether a function declared by `declarator` returns its declaration's
    type (or a pointer or reference to it): `*f(void)`, but not
    `(*f(int))(char)`, which returns a function pointer.
    """
    current = inner(declarator)
    if current is None or current.type != "function_declarator":
        return False
    name = inner(current.child_by_field_name("declarator"))
    return name is not None and name.type in NAMES


def template_argument(node: tree_sitter.Node) -> tree_sitter.Node | None:
    """
    The type of the first template argument of a (qualified) template name:
    `T` in `std::unique_ptr<T, D>`.
    """
    while node.type == "qualified_identifier":
        name = node.child_by_field_name("name")
        if name is None:
            return None
        node = name
    arguments = node.child_by_field_name("arguments")
    if node.type not in ("template_type", "template_function") or arguments is None:
        return None
    for argument in arguments.named_children:
        if argument.type == "type_descriptor":
            return argument.child_by_field_name("type")
    return None
