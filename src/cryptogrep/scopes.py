"""
Building blocks for language plugins that track the types of local names:
lexical scopes, what a name can be bound to, and member lookup through the
catalogs' base types.
"""

from __future__ import annotations

import bisect
from collections.abc import Callable, MutableMapping, Sequence
from dataclasses import dataclass, field, replace

from .catalog import Catalog
from .model import MAX_LITERAL, Argument, Literal, SiteValue, Symbol, UsageSite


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
    declaration: int | None = field(default=None, kw_only=True)
    literal: Literal | None = field(default=None, kw_only=True)


class ReturnLinks:
    """Resolve receivers after all same-file function bodies have been walked."""

    def __init__(self) -> None:
        self.calls: dict[tuple[int, int], int] = {}
        self.results: dict[int, SiteValue] = {}
        self.pending: dict[int, int] = {}

    def returned(self, declaration: int, values: list[Argument | None]) -> None:
        """Keep a single source shared by every normal return."""
        if (
            values
            and isinstance(values[0], SiteValue)
            and all(v == values[0] for v in values)
        ):
            self.results[declaration] = values[0]

    def receiver(self, site: SiteValue, owner: tuple[int, int]) -> None:
        if owner in self.calls:
            self.pending[site.site] = self.calls[owner]

    def resolve(self, sites: list[UsageSite]) -> None:
        for index, declaration in self.pending.items():
            if result := self.results.get(declaration):
                sites[index] = replace(sites[index], receiver=result)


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
    `known` is its value when the plugin knows it exactly: a constant or the
    value reaching this use.
    """

    type: Type | None
    known: Argument | None = None


# What a name in a scope refers to. A `Symbol` binding names a catalog symbol
# directly, e.g. an imported function or a type alias.
Binding = Module | Namespace | Value | LocalType | LocalFunction | Symbol


UNKNOWN = Value(None)


def arithmetic(
    left: Argument | None, op: str, right: Argument | None, limit: int
) -> Literal | None:
    """Fold exact integer operations within the range guaranteed by the caller."""
    if not isinstance(left, Literal) or not isinstance(right, Literal):
        return None
    a, b = left.value, right.value
    if isinstance(a, str) and isinstance(b, str) and op == "+":
        return Literal(a + b) if len(a) + len(b) <= MAX_LITERAL else None
    if not isinstance(a, int) or not isinstance(b, int) or max(abs(a), abs(b)) > limit:
        return None
    if op == "+":
        result = a + b
    elif op == "-":
        result = a - b
    elif op == "*":
        result = a * b
    elif op == "/" and b and a % b == 0:
        result = a // b
    else:
        return None
    return Literal(result) if abs(result) <= limit else None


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
        if replace(a, known=None) == replace(b, known=None):
            return replace(a, known=known)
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
    were ever given. A function without nested closures can disable
    `record_history`. Tracing forks still record their writes.
    `local_names` are local to the scope wherever they are
    bound: looking one up before it is bound on the current path gives None
    instead of an enclosing scope's binding.
    """

    def __init__(
        self,
        parent: Scope | None = None,
        *,
        merge: Callable[[Binding, Binding], Binding] | None = None,
        closure: bool = False,
        local_names: frozenset[str] = frozenset(),
        record_history: bool = True,
    ) -> None:
        self.merge = merge or (parent.merge if parent else join_bindings)
        self.identity = object()
        self._block = False
        self.parent = parent
        self.closure = closure
        self.local_names = local_names
        self._names: dict[str, Binding] = {}
        self._shared = False
        self._history: dict[str, Binding] = {}
        self._record_history = record_history
        # The records of the tracing forks this scope is a fork of, innermost
        # last.
        self._traces: tuple[dict[str, Binding], ...] = ()
        # Whether no scope from this one outward is a closure or has local
        # names: names are then looked up on the current path only.
        self._plain = (
            not closure and not local_names and (parent is None or parent._plain)
        )

    def block(self) -> Scope:
        """Create a lexical block in the same function as this scope."""
        child = Scope(self)
        child._block = True
        return child

    def assign(
        self, name: str, known: Argument | None, *, inferred: Type | None = None
    ) -> None:
        """Update the nearest local declaration, retaining its static type."""
        current = self
        while name not in current._names and current._block and current.parent:
            current = current.parent
        old = current.get(name)
        if isinstance(old, Value):
            current.bind(name, replace(old, type=inferred or old.type, known=known))

    def hide_changes(self, names: frozenset[str]) -> None:
        """A deferred body can see any later assignment of a captured name."""
        for name in names:
            old = self.lookup(name)
            if isinstance(old, Value):
                self.bind(name, replace(old, known=None))

    def invalidate(self, names: frozenset[str]) -> None:
        """Forget values that may be changed by an untracked path."""
        for name in names:
            self.assign(name, None)

    def _writable(self) -> dict[str, Binding]:
        if self._shared:
            self._names = self._names.copy()
            self._shared = False
        return self._names

    def bind(self, name: str, binding: Binding) -> None:
        self._writable()[name] = binding
        records = (
            (self._history, *self._traces) if self._record_history else self._traces
        )
        for record in records:
            old = record.get(name)
            record[name] = binding if old is None else self.merge(old, binding)

    def forget(self, name: str) -> None:
        """
        Makes `name` unknown on the current path without giving it a new
        value, e.g. where a loop's iterations meet: its history is kept.
        """
        self._writable()[name] = UNKNOWN

    def narrow(self, name: str, binding: Binding) -> None:
        """
        Gives `name` a more exact binding on the current path, e.g. after a
        check of its type, without changing its history: its value is the same.
        """
        self._writable()[name] = binding

    def unbind(self, name: str) -> None:
        """Removes `name` from the current path; its history is kept."""
        self._writable().pop(name, None)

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
        Copy the blocks in this function, sharing history and outer functions. With
        `trace`, the fork and its forks record the join of every binding
        they give each name (see `trace`), as do the tracing forks it is a
        fork of.
        """
        blocks = []
        current = self
        while current._block and current.parent:
            blocks.append(current)
            current = current.parent
        branch = current._fork(current.parent, trace)
        for block in reversed(blocks):
            branch = block._fork(branch, trace)
        return branch

    def _fork(self, parent: Scope | None, trace: bool) -> Scope:
        branch = Scope(
            parent,
            merge=self.merge,
            closure=self.closure,
            local_names=self.local_names,
            record_history=self._record_history,
        )
        branch.identity = self.identity
        branch._block = self._block
        branch._names = self._names
        branch._shared = self._shared = True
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
        current = self
        while True:
            current._join(branches)
            if not current._block or not current.parent or not branches:
                return
            current = current.parent
            branches = [b.parent for b in branches if b.parent]

    def enclosing(self, outer: Scope) -> Scope | None:
        """Find the copy of an enclosing block on this path."""
        current: Scope | None = self
        while current is not None and current.identity is not outer.identity:
            current = current.parent
        return current

    def _lineage(self) -> dict[object, Scope]:
        blocks = {}
        current: Scope | None = self
        while current is not None:
            blocks[current.identity] = current
            current = current.parent
        return blocks

    def join_incoming(
        self,
        paths: Sequence[Scope],
        *,
        skipped: Callable[[Scope, str, Value], Value] | None = None,
    ) -> bool:
        """Merge only paths reaching a label, retaining its lexical declarations."""
        if not paths:
            return False
        # Paths may start in sibling blocks. Index each path once so matching
        # every ancestor takes linear work even for deeply nested cleanups.
        indexed = [path._lineage() for path in paths]
        current: Scope | None = self
        while current is not None:
            if current._names:
                incoming = [blocks.get(current.identity) for blocks in indexed]
                current._merge_values(incoming, skipped)
            if not current._block:
                break
            current = current.parent
        return True

    def _merge_values(
        self,
        paths: Sequence[Scope | None],
        skipped: Callable[[Scope, str, Value], Value] | None,
    ) -> None:
        for name, old in self._names.items():
            if not isinstance(old, Value):
                continue
            merged: Binding | None = None
            for path in paths:
                item = path.get(name) if path else None
                if not isinstance(item, Value):
                    item = (
                        skipped(self, name, old)
                        if skipped
                        else replace(old, known=None)
                    )
                merged = item if merged is None else self.merge(merged, item)
            assert merged is not None
            if old != merged:
                self.narrow(name, merged)

    def _join(self, branches: Sequence[Scope]) -> None:
        if branches:
            first = branches[0]
            if all(other._names is first._names for other in branches[1:]):
                self._names = first._names
                first._shared = self._shared = True
                return
        names = branches[0]._names.copy() if branches else {}
        for branch in branches[1:]:
            for name, binding in branch._names.items():
                previous = names.get(name)
                if previous is not binding:
                    names[name] = (
                        binding if previous is None else self.merge(previous, binding)
                    )
        self._names = names
        self._shared = False


def names_between(
    writes: list[tuple[int, str]], start: int, end: int
) -> frozenset[str]:
    """Return names written in the half-open byte range of a syntax node."""
    first = bisect.bisect_left(writes, (start, ""))
    stop = bisect.bisect_left(writes, (end, ""))
    return frozenset(name for _, name in writes[first:stop])


class JumpGraph:
    """Statement edges and reaching definitions for one function with backward jumps.

    Statement and write positions are byte offsets. Entry is -1. Each local has
    one bit, so a walk can find the last writes for several locals together.
    """

    def __init__(self) -> None:
        self.successors: dict[int, set[int]] = {}
        self.predecessors: dict[int, set[int]] = {}
        self.sources: dict[int, list[int]] = {}
        self.skipped: dict[tuple[int, int], int] = {}
        self.written: MutableMapping[int, int] = {}
        self.targets: dict[tuple[int, int], int | None] = {}
        self.blocks: list[tuple[int, dict[str, int]]] = []
        self.bits: dict[int, int] = {}
        self.lifetimes: list[tuple[int, int, int]] = []
        self.prefix = True
        self.active: dict[int, int] = {}
        self.unresolved: set[int] = set()
        self.stable = 0
        self.bindings: dict[int, Value] = {}
        self.locals: dict[tuple[object, str], int] = {}

    def edge(self, src: int, dst: int | None) -> None:
        if dst is not None:
            self.successors.setdefault(src, set()).add(dst)

    def jump(self, src: int, dst: int) -> None:
        self.edge(src, dst)
        if src > dst:
            self.sources.setdefault(dst, []).append(src)

    def block(self, end: int) -> None:
        self.blocks.append((end, {}))

    def advance(self, pos: int) -> None:
        """Leave completed lexical blocks while indexing in source order."""
        while self.blocks and self.blocks[-1][0] <= pos:
            self.blocks.pop()

    def declare(self, pos: int, name: str, target: int, *, reuse: bool = False) -> None:
        end, names = self.blocks[-1]
        if reuse and name in names:
            self.write(pos, name, target)
            return
        bit = 1 << len(self.bits)
        names[name] = bit
        self.bits[target] = bit
        self.lifetimes.append((pos, end, bit))
        if self.prefix:
            self.stable |= bit
        self.written[pos] = self.written.get(pos, 0) | bit
        self.targets[pos, bit] = target

    def write(self, pos: int, name: str, target: int | None) -> None:
        for _, names in reversed(self.blocks):
            if bit := names.get(name):
                self.stable &= ~bit
                self.written[pos] = self.written.get(pos, 0) | bit
                self.targets[pos, bit] = target
                return
        self.unresolved.add(pos)

    def prepare(self) -> None:
        """Keep reachable edges and mark transitions past initializers."""
        pending = [-1]
        seen: set[int] = set()
        while pending:
            pos = pending.pop()
            if pos in seen:
                continue
            seen.add(pos)
            for dst in self.successors.get(pos, ()):
                self.predecessors.setdefault(dst, set()).add(pos)
                pending.append(dst)
        for label, sources in self.sources.items():
            self.sources[label] = [src for src in sources if src in seen]
        self._mark_skipped(seen)
        self.successors.clear()
        self.blocks.clear()

    def _mark_skipped(self, seen: set[int]) -> None:
        # Include the declaration at its own position on outgoing edges only.
        events = [
            (point, bit) for start, end, bit in self.lifetimes for point in (start, end)
        ]
        events.sort(reverse=True)
        active = 0
        masks: dict[int, int] = {}
        for pos in sorted(seen):
            while events and events[-1][0] <= pos:
                active ^= events.pop()[1]
            masks[pos] = active
        self.active = {label: masks[label] for label in self.sources if label in seen}
        for dst, parents in self.predecessors.items():
            for src in parents:
                missing = masks[dst] & ~masks[src] & ~self.written.get(dst, 0)
                if missing:
                    self.skipped[src, dst] = missing

    def unchanged(self, label: int) -> bool:
        """Prove every back edge just carries the existing label input around.

        Stop at the label. An independent entry, skipped declaration or write
        to a visible local requires the full reaching definitions search.
        """
        pending = [(src, label) for src in self.sources.get(label, ())]
        seen = {label}
        while pending:
            pos, dst = pending.pop()
            if (pos, dst) in self.skipped:
                return False
            if pos in seen:
                continue
            if pos < label or pos in self.unresolved:
                return False
            if self.written.get(pos, 0) & self.active[label]:
                return False
            seen.add(pos)
            pending.extend((prev, pos) for prev in self.predecessors[pos])
        return True

    def search(
        self, label: int, sources: Sequence[int], needed: int
    ) -> tuple[dict[int, set[int]], int]:
        """Find the last writes along each reachable route into the label."""
        pending: list[tuple[int, int]] = []
        seen: dict[int, int] = {}
        unknown = 0

        def follow(src: int, dst: int, mask: int) -> None:
            nonlocal unknown
            missing = mask & self.skipped.get((src, dst), 0)
            unknown |= missing
            fresh = mask & ~missing & ~seen.get(src, 0)
            if fresh:
                seen[src] = seen.get(src, 0) | fresh
                pending.append((src, fresh))

        for src in sources:
            follow(src, label, needed)
        definitions: dict[int, set[int]] = {}
        while pending:
            pos, mask = pending.pop()
            if pos == -1:
                unknown |= mask
                continue
            found = mask & self.written.get(pos, 0)
            rest = mask & ~found
            unknown |= self._definitions(pos, found, definitions)
            if rest:
                for prev in self.predecessors[pos]:
                    follow(prev, pos, rest)
        return definitions, unknown

    def _definitions(
        self, pos: int, found: int, definitions: dict[int, set[int]]
    ) -> int:
        """Collect definite writes and return the mask of uncertain writes."""
        unknown = 0
        while found:
            bit = found & -found
            found ^= bit
            target = self.targets[pos, bit]
            if target is None:
                unknown |= bit
            else:
                definitions.setdefault(bit, set()).add(target)
        return unknown

    def save(self, scope: Scope, name: str, target: int) -> None:
        """Save the actual binding after conversion and mutation checks."""
        binding = scope.lookup(name)
        if isinstance(binding, Value):
            self.bindings[target] = binding
            if target in self.bits:
                self.locals[scope.identity, name] = target
                if binding.known is None:
                    self.stable &= ~self.bits[target]

    def backward(self, scope: Scope, label: int) -> Scope | None:
        """Form one input from the reachable backward jumps without replaying sites."""
        sources = self.sources.get(label)
        if not sources:
            return None
        path = scope.fork()
        needed, pending = self._restore_stable(path)
        if needed:
            definitions, unknown = self.search(label, sources, needed)
            for block, name, old, bit in pending:
                merged: Binding | None = None
                if not unknown & bit:
                    for offset in definitions.get(bit, ()):
                        binding = self.bindings.get(offset)
                        if binding is None:
                            merged = None
                            break
                        merged = (
                            binding if merged is None else block.merge(merged, binding)
                        )
                block.narrow(name, merged or replace(old, known=None))
        return path

    def _restore_stable(
        self, path: Scope
    ) -> tuple[int, list[tuple[Scope, str, Value, int]]]:
        """Restore stable initializers and request the remaining definitions."""
        needed = 0
        pending: list[tuple[Scope, str, Value, int]] = []
        current: Scope | None = path
        while current:
            for name, old in current.names().items():
                if not isinstance(old, Value):
                    continue
                target = self.locals.get((current.identity, name))
                if target is None:
                    current.narrow(name, replace(old, known=None))
                    continue
                bit = self.bits[target]
                if bit & self.stable:
                    current.narrow(name, self.bindings[target])
                else:
                    pending.append((current, name, old, bit))
                    needed |= bit
            current = current.parent if current._block else None
        return needed, pending


class JumpPaths:
    """Index label destinations and collect live forward paths."""

    def __init__(self) -> None:
        self.labels: dict[tuple[int, str], int] = {}
        self.graph_owners: set[int] = set()
        self.paths: dict[tuple[int, str], list[Scope]] = {}
        self.graph: JumpGraph | None = None

    def index(self, jumps: list[tuple[tuple[int, str], int]]) -> None:
        for key, pos in jumps:
            if pos > self.labels.get(key, pos):
                self.graph_owners.add(key[0])

    def jump(self, key: tuple[int, str], scope: Scope, *, position: int = -1) -> None:
        if position < self.labels.get(key, position + 1):
            self.paths.setdefault(key, []).append(scope.fork())

    def arrive(
        self,
        key: tuple[int, str],
        scope: Scope,
        *,
        fallthrough: bool,
        skipped: Callable[[Scope, str, Value], Value] | None = None,
    ) -> bool:
        """Consume the live inputs to this label exactly once."""
        paths = self.paths.pop(key, [])
        if self.graph:
            label = self.labels[key]
            if not (fallthrough or paths) or not self.graph.unchanged(label):
                if backward := self.graph.backward(scope, label):
                    paths.append(backward)
        if fallthrough:
            if not paths:
                return True
            paths.append(scope)
        return scope.join_incoming(paths, skipped=skipped)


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
