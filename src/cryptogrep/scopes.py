"""
Building blocks for language plugins that track the types of local names:
lexical scopes, what a name can be bound to, and member lookup through the
catalogs' base types.
"""

from __future__ import annotations

from collections.abc import Sequence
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


UNKNOWN = Value(None)


def join_types(a: Type | None, b: Type | None) -> Type | None:
    """
    The type a value has where control flow from two paths meets: the type
    if both agree; for two catalog types of the same name, that name under
    the modules of both (a library imported under one of two names,
    whichever is installed); otherwise unknown.
    """
    if a == b:
        return a
    if isinstance(a, Symbol) and isinstance(b, Symbol) and a.name == b.name:
        return Symbol(a.name, a.modules | b.modules)
    return None


def join_bindings(a: Binding, b: Binding) -> Binding:
    """
    What a name refers to where two paths meet: the binding if both agree,
    the union of two module bindings, and for two values the join of their
    types, with a known value only if both have the same one. Bindings that
    disagree otherwise give `UNKNOWN`.
    """
    if a == b:
        return a
    if isinstance(a, Symbol) and isinstance(b, Symbol):
        joined = join_types(a, b)
        return joined if isinstance(joined, Symbol) else UNKNOWN
    if isinstance(a, Module) and isinstance(b, Module):
        return Module(a.paths | b.paths)
    if isinstance(a, Value) and isinstance(b, Value):
        known = a.known if a.known == b.known else None
        return Value(join_types(a.type, b.type), known)
    return UNKNOWN


class Scope:
    """
    A lexical scope: the names bound in it on the current path of control
    flow, and the enclosing scope.

    Languages whose names can be rebound use the rest. `fork` and `join`
    follow branches of control flow. A `closure` scope's code runs later
    than the code around it (a function body), so the names of enclosing
    scopes are looked up in their history: the join of every binding they
    were ever given. `local_names` are local to the scope wherever they are
    bound: looking one up before it is bound on the current path gives None
    instead of an enclosing scope's binding.
    """

    def __init__(
        self,
        parent: Scope | None = None,
        *,
        closure: bool = False,
        local_names: frozenset[str] = frozenset(),
    ) -> None:
        self.parent = parent
        self.closure = closure
        self.local_names = local_names
        self._names: dict[str, Binding] = {}
        self._history: dict[str, Binding] = {}
        # The records of the tracing forks this scope is a fork of, innermost
        # last.
        self._traces: tuple[dict[str, Binding], ...] = ()
        # Whether no scope from this one outward is a closure or has local
        # names: names are then looked up on the current path only.
        self._plain = (
            not closure and not local_names and (parent is None or parent._plain)
        )

    def bind(self, name: str, binding: Binding) -> None:
        self._names[name] = binding
        for record in (self._history, *self._traces):
            old = record.get(name)
            record[name] = binding if old is None else join_bindings(old, binding)

    def forget(self, name: str) -> None:
        """
        Makes `name` unknown on the current path without giving it a new
        value, e.g. where a loop's iterations meet: its history is kept.
        """
        self._names[name] = UNKNOWN

    def narrow(self, name: str, binding: Binding) -> None:
        """
        Gives `name` a more exact binding on the current path, e.g. after a
        check of its type, without changing its history: its value is the same.
        """
        self._names[name] = binding

    def unbind(self, name: str) -> None:
        """Removes `name` from the current path; its history is kept."""
        self._names.pop(name, None)

    def get(self, name: str) -> Binding | None:
        """The binding of `name` in this scope itself, on the current path."""
        return self._names.get(name)

    def names(self) -> dict[str, Binding]:
        """The names bound in this scope on the current path, e.g. a class body's."""
        return dict(self._names)

    def lookup(self, name: str) -> Binding | None:
        scope: Scope | None = self
        if self._plain:
            while scope is not None:
                if name in scope._names:
                    return scope._names[name]
                scope = scope.parent
            return None
        # Whether the code runs after the code of the scopes being searched.
        later = False
        while scope is not None:
            names = scope._history if later else scope._names
            if name in names:
                return names[name]
            if not later and name in scope.local_names:
                return None
            later = later or scope.closure
            scope = scope.parent
        return None

    def fork(self, trace: bool = False) -> Scope:
        """
        A copy for one path of control flow, sharing parent and history. With
        `trace`, the fork and its forks record the join of every binding
        they give each name (see `trace`), as do the tracing forks it is a
        fork of.
        """
        branch = Scope(self.parent, closure=self.closure, local_names=self.local_names)
        branch._names = dict(self._names)
        branch._history = self._history
        branch._traces = (*self._traces, {}) if trace else self._traces
        return branch

    def trace(self) -> dict[str, Binding]:
        """
        What the names were bound to in a tracing fork and its forks, joined,
        e.g. the values a name may hold where an exception leaves a `try`
        body.
        """
        return dict(self._traces[-1]) if self._traces else {}

    def join(self, branches: Sequence[Scope]) -> None:
        """
        Sets this scope's names to what holds where `branches`, forks of it,
        meet. A name bound on only some paths keeps the join of those
        bindings, since using it on the other paths would fail.
        """
        names: dict[str, Binding] = {}
        for branch in branches:
            for name, binding in branch._names.items():
                names[name] = (
                    join_bindings(names[name], binding) if name in names else binding
                )
        self._names = names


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
