"""
Building blocks for language plugins that track the types of local names:
lexical scopes, what a name can be bound to, and member lookup through the
catalogs' base types.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .catalog import Catalog
from .model import Argument, Symbol


@dataclass(frozen=True)
class Module:
    """A name bound to imported modules, e.g. a Go package name."""

    paths: frozenset[str]


@dataclass(frozen=True)
class Namespace:
    """
    A name bound to a namespace, e.g. a C++ namespace alias: qualified names
    through it start with `name`.
    """

    name: str


@dataclass(frozen=True)
class LocalFunction:
    """A function or method declared in the scanned file, with its result types."""

    returns: tuple[Type | None, ...]


@dataclass(eq=False)
class LocalType:
    """
    A type declared in the scanned file, or a type parameter (which has no
    known members). `fields` and `methods` are its own members; `embedded`
    lists the types whose members it promotes.
    """

    name: str
    fields: dict[str, Type | None] = field(default_factory=dict)
    methods: dict[str, LocalFunction] = field(default_factory=dict)
    embedded: list[Type] = field(default_factory=list)


# The type of a value: a catalog type, a type declared in the scanned file,
# or None when it is unknown.
Type = Symbol | LocalType


@dataclass(frozen=True)
class Value:
    """
    A name bound to a variable, parameter or constant of type `type`.
    `known` is its value when the plugin knows it exactly: a constant, or a
    local that is initialised once and never reassigned.
    """

    type: Type | None
    known: Argument | None = None


# What a name in a scope refers to. A `Symbol` binding names a catalog symbol
# directly, e.g. an imported function or a type alias.
Binding = Module | Namespace | Value | LocalType | LocalFunction | Symbol


class Scope:
    """A lexical scope: names bound in it, and the enclosing scope."""

    def __init__(self, parent: Scope | None = None) -> None:
        self.parent = parent
        self._names: dict[str, Binding] = {}

    def bind(self, name: str, binding: Binding) -> None:
        self._names[name] = binding

    def lookup(self, name: str) -> Binding | None:
        scope: Scope | None = self
        while scope is not None:
            if name in scope._names:
                return scope._names[name]
            scope = scope.parent
        return None


def find_member(
    catalog: Catalog, owner: Symbol, name: str, separator: str
) -> Symbol | None:
    """
    Finds the member `name` of the catalog type `owner`: the symbol
    `<type><separator><name>` for the first type that has it, searching
    `owner` and then its base types breadth-first. A type has a member if a
    catalog lists it as a symbol or knows its type (a field that catalogs
    do not report). Returns None if `owner` and its bases have no such
    member.
    """
    queue = [owner]
    seen: set[Symbol] = set()
    while queue:
        current = queue.pop(0)
        if current in seen:
            continue
        seen.add(current)
        member = Symbol(f"{current.name}{separator}{name}", current.modules)
        if catalog.declares(member) or catalog.field_type(member) is not None:
            return member
        queue.extend(catalog.bases(current))
    return None
