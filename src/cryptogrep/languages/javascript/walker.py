"""
The JavaScript and TypeScript walker: walks one file in the order its code
runs, tracking what names refer to on each path of control flow, and
records a usage site for each expression or type that names a catalog
symbol.

Names are kept in one `Scope` per function (and one for the module). A name
declared in a block (`let`, `const`, `class`) is kept under a key of its
own, `name@<offset of the block>`, so that it does not hide a name of the
same function outside the block; `frames` say which declaration a name in
the code being walked refers to.
"""

from __future__ import annotations

import bisect
import dataclasses
from collections.abc import Callable, Generator, Iterator
from dataclasses import dataclass, field
from typing import Any, Generic, TypeVar

import tree_sitter

from cryptogrep.languages.javascript.names import (
    CLASSES,
    FUNCTIONS,
    TYPE,
    block_names,
    declarator_names,
    function_names,
    import_names,
    is_relative,
    name_text,
    pattern_names,
    specifier,
    var_names,
    write_effects,
)

from ...catalog import Catalog
from ...model import (
    MAX_ITEMS,
    MAX_LITERAL,
    MAX_PROPERTIES,
    Argument,
    ArrayValue,
    Literal,
    Location,
    ObjectValue,
    SiteValue,
    SourceFile,
    Symbol,
    Syntax,
    UsageSite,
)
from ...scopes import (
    UNKNOWN,
    Binding,
    LocalFunction,
    LocalType,
    Module,
    Scope,
    Type,
    Value,
    arithmetic,
    find_member,
    join_bindings,
    join_types,
)
from ...treesitter import node_text
from .literals import integer_value, string_value

# Methods and fields are named `Type.member`.
SEPARATOR = "."
# The module that catalogs list global names under, as `build` names the
# declarations of script files: `crypto`, `CryptoKey`.
GLOBAL = "globalThis"
# Names of the global object.
GLOBAL_OBJECTS = frozenset({"globalThis", "window", "self", "global"})
# Generic types that hold a value of their first type argument, as far as
# calling its methods goes: catalogs record a function's result unwrapped
# from its promise, and `await` is transparent.
TRANSPARENT = frozenset(
    {"Promise", "PromiseLike", "Awaited", "Readonly", "NonNullable", "Required"}
)
# Type expressions that stand for no value at all: `T | null` holds a T.
NULLISH = frozenset({"null", "undefined", "void", "never"})
# Expressions that only pass on the value of the expression they hold.
WRAPPERS = frozenset({"parenthesized_expression", "non_null_expression"})
# Object and array literals nested deeper than this have no known value.
MAX_DEPTH = 8

# What an expression names: a catalog symbol, a module, or a function or
# class of the scanned file.
Referent = Symbol | Module | LocalType | LocalFunction | None
NodeKey = tuple[int, int]


@dataclass(frozen=True)
class Function(LocalFunction):
    """
    A function of the scanned file, defined at `key` (its byte range).
    `infer` finds the result type of a function without a result
    annotation from its `return` statements.
    """

    key: NodeKey = (0, 0)
    infer: Callable[[], Steps[Type | None]] | None = field(
        default=None, compare=False, hash=False
    )


@dataclass(frozen=True)
class Evaluated:
    """
    What an expression names, if anything, the type of its value, and its
    value where known: a literal, or the value of a site.
    """

    referent: Referent = None
    type: Type | None = None
    known: Argument | None = None


NOTHING = Evaluated()
# A nullish argument reaches a call, but cannot be a method receiver.
NULLISH_VALUE = Value(None)

# A key of an object literal: its name, its node and the value it gives.
_ObjectKey = tuple[str, tree_sitter.Node, Argument | None]

T = TypeVar("T")


def _trim_arguments(values: list[Argument | None]) -> list[Argument | None]:
    while values and values[-1] is None:
        values.pop()
    return values


Container = ObjectValue | ArrayValue

# Inherited by ordinary object literals before any changes to Object.prototype.
OBJECT_PROTOTYPE = frozenset(
    {
        "constructor",
        "hasOwnProperty",
        "isPrototypeOf",
        "propertyIsEnumerable",
        "toLocaleString",
        "toString",
        "valueOf",
        "__defineGetter__",
        "__defineSetter__",
        "__lookupGetter__",
        "__lookupSetter__",
        "__proto__",
    }
)


def _properties(obj: Container) -> dict[str, Argument | None]:
    if isinstance(obj, ArrayValue):
        return {str(i): item for i, item in enumerate(obj.items)}
    return dict(obj.properties)


def _elements(node: tree_sitter.Node) -> Iterator[tree_sitter.Node | None]:
    """A comma without a preceding element contributes a hole."""
    empty = True
    for child in node.children:
        if child.type == ",":
            if empty:
                yield None
            empty = True
        elif child.is_named and child.type != "comment":
            yield child
            empty = False


def _index(name: str) -> int | None:
    if len(name) > 8 or not name.isascii() or not name.isdecimal():
        return None
    index = int(name)
    return index if index < MAX_ITEMS and str(index) == name else None


class _Task(Generic[T]):
    """
    A part of the walk that another part needs done before it continues.
    Code nests these deeper than recursion allows, so each part is a
    generator that yields the tasks it needs, and the generators are run
    from a stack (`Walker.complete`). `result` is what `steps` returned.
    """

    result: T

    def __init__(self, steps: Steps[T]) -> None:
        self.steps = steps


# A part of the walk that returns a T.
Steps = Generator[_Task[Any], None, T]


def _nested(steps: Steps[T]) -> Steps[T]:
    """Has `steps` done as a task of its own; returns its result."""
    task = _Task(steps)
    yield task
    return task.result


@dataclass(frozen=True)
class Frame:
    """
    The names that a function (`suffix` None) or a block declares, and the
    function whose scope holds them. Names that functions nested in that
    function assign (`captured`) may change whenever those run. We also
    track object and array writes in
    deferred bodies (`escaped`).
    """

    names: frozenset[str]
    suffix: int | None
    function: int
    captured: frozenset[str] = frozenset()
    escaped: frozenset[str] = frozenset()

    def key(self, name: str) -> str:
        return name if self.suffix is None else f"{name}@{self.suffix}"


@dataclass
class _Exits:
    """The states of control flow in which a loop's or switch's body ends early."""

    breaks: list[Scope] = field(default_factory=list)
    continues: list[Scope] = field(default_factory=list)


def _field(node: tree_sitter.Node, name: str) -> tree_sitter.Node | None:
    return node.child_by_field_name(name)


def _key(node: tree_sitter.Node) -> NodeKey:
    return (node.start_byte, node.end_byte)


def _statements(node: tree_sitter.Node | None) -> list[tree_sitter.Node]:
    """The statements of a block, or a statement on its own (`if (c) f();`)."""
    if node is None:
        return []
    if node.type == "statement_block":
        return node.named_children
    if node.type in ("else_clause", "finally_clause") and node.named_children:
        return _statements(node.named_children[-1])
    return [node]


def _unwrap(node: tree_sitter.Node) -> tree_sitter.Node:
    while node.type in WRAPPERS and node.named_children:
        children = [c for c in node.named_children if c.type != "comment"]
        if len(children) != 1:
            break
        node = children[0]
    return node


def _pattern_entry(
    node: tree_sitter.Node,
) -> tuple[tree_sitter.Node | None, tree_sitter.Node | None, tree_sitter.Node | None]:
    """Return the property key, assignment target and optional default."""
    if node.type == "shorthand_property_identifier_pattern":
        return node, node, None
    if node.type == "object_assignment_pattern":
        key = _field(node, "left")
        return key, key, _field(node, "right")
    key, inner = _field(node, "key"), _field(node, "value")
    if inner is not None and inner.type == "assignment_pattern":
        return key, _field(inner, "left"), _field(inner, "right")
    return key, inner, None


def _operator(node: tree_sitter.Node) -> str:
    operator = _field(node, "operator")
    return operator.type if operator is not None else ""


class Walker:
    """
    Walks one JavaScript or TypeScript file. Statements are walked in the
    order they run, each path of control flow in a fork of the scope, and
    the scope continues with the join of the paths that reach the end of
    the statement. Function bodies run later than the code around them, so
    they are walked after it, in scopes that see what the enclosing scopes
    ever bound.
    """

    def __init__(self, file: SourceFile, data: bytes, catalog: Catalog) -> None:
        self.file = file
        self.data = data
        self.catalog = catalog
        self.sites: list[UsageSite] = []
        self.frames: tuple[Frame, ...] = ()
        # The key of the function whose body is being walked (0: the module).
        self.function = 0
        # The type of `this`, and the class whose method is walked (`super`).
        self.this: Type | None = None
        self.current_class: LocalType | None = None
        # Function bodies waiting to be walked, in the order they were defined.
        self.deferred: list[Callable[[], None]] = []
        # Whether sites are recorded: not while a walk only collects types.
        self.recording = True
        # The loops and `switch` statements being walked, innermost last, and
        # those that labels name.
        self.breakable: list[_Exits] = []
        self.loops: list[_Exits] = []
        self.labels: dict[str, _Exits] = {}
        # Assignments and calls can change a binding or freeze its value.
        # Fork only when a conditional operand can have such effects.
        self.assignments: list[int] = []
        self.closures: list[int] = []
        # While a function's result type is inferred: the types it returns.
        self.returns: list[Type | None] | None = None
        # The inferred result types, once the code around every function
        # has run, and the functions being inferred.
        self.final = False
        self.inferred: dict[NodeKey, Type | None] = {}
        self.inferring: set[NodeKey] = set()
        # While the methods of a class are walked for the types of the
        # fields they assign (`this.x = v`): the class and those types.
        self.collecting: LocalType | None = None
        self.assigned_fields: dict[str, list[Type | None]] = {}
        # The classes waiting for their fields to be collected, with the
        # walks of their methods; the classes whose fields are known, with
        # the fields they annotate.
        self.uncollected: list[tuple[LocalType, list[Callable[[], None]]]] = []
        self.collected: set[LocalType] = set()
        self.annotated_names: dict[LocalType, set[str]] = {}
        # The keys of each object literal's value, by the value's identity
        # (the value is kept so that its identity is not reused): a key's
        # name, its node and the value it gives, None for a key that a later
        # spread or key of the same name may replace.
        self.origins: dict[int, frozenset[int]] = {}
        # A setter can mutate its argument instead of storing it as a property.
        self.setters: dict[int | LocalType, set[str | None]] = {}
        # Only direct literals with explicit keys can prove a key absent.
        # Joins and writes create new snapshots, without that guarantee.
        self.complete_literals: set[int] = set()
        # A write creates a new array snapshot, so copies of the same snapshot
        # can share their immutable indexed properties, never their identities.
        self.indexed_copies: dict[int, ObjectValue] = {}
        # Candidate names include enclosing containers. Check each current
        # binding on the path before changing it.
        self.aliases: dict[int, set[str]] = {}
        # Temporary references live only until the current expression finishes.
        self.pending: set[str] = set()
        self.lengths: dict[int, frozenset[int]] = {}
        self.nullish_slots: dict[int, frozenset[int]] = {}
        # A hole runs a destructuring default. An explicit null does not.
        self.array_defaults: dict[int, dict[int, bool]] = {}
        # For an unbounded spread, remember the earliest possible suffix
        # position and where the suffix is stored in the literal.
        self.spreads: dict[int, tuple[int, int | None]] = {}
        # A fixed write replaces just that index. Keep the original suffix
        # for reads at other indices where the spread may have shifted it.
        self.overwrites: dict[int, dict[str, Argument | None]] = {}
        self.literals: dict[int, tuple[Container, list[_ObjectKey]]] = {}
        # The object keys that are already sites of a field: a literal used
        # in several places, or as several types, gives one site per key.
        self.typed_keys: dict[NodeKey, int] = {}
        # How many object and array literals the expression being walked is
        # nested in.
        self.depth = 0
        self.own_fields: dict[LocalType, dict[str, Type | None]] = {}

    def text(self, node: tree_sitter.Node) -> str:
        return name_text(self.data, node)

    def complete(self, steps: Steps[T]) -> T:
        """Runs `steps` and the tasks it yields, from a stack (see `_Task`)."""
        task = _Task(steps)
        stack: list[_Task[Any]] = [task]
        while stack:
            current = stack[-1]
            try:
                stack.append(next(current.steps))
            except StopIteration as stop:
                current.result = stop.value
                stack.pop()
        return task.result

    # Names.

    def frame_of(self, name: str) -> Frame | None:
        """The frame of the declaration that `name` refers to here, if any."""
        for frame in reversed(self.frames):
            if name in frame.names:
                return frame
        return None

    def lookup(self, name: str, scope: Scope) -> tuple[bool, Binding | None]:
        """
        Whether the code declares `name` where it is used, and what it
        refers to on the current path (None if it is not bound yet).
        """
        frame = self.frame_of(name)
        if frame is None:
            return False, None
        return True, scope.lookup(frame.key(name))

    def bind(self, name: str, binding: Binding, scope: Scope) -> None:
        """
        Binds `name` where it is declared; a name that a nested function
        may change is unknown in the function that declares it.
        """
        frame = self.frame_of(name)
        if frame is None:
            # A global, assigned without a declaration: not tracked.
            return
        if name in frame.captured and frame.function == self.function:
            binding = UNKNOWN
        self.store(frame.key(name), binding, scope)

    def children(self, obj: Container) -> Iterator[Container]:
        values = (
            obj.items if isinstance(obj, ArrayValue) else dict(obj.properties).values()
        )
        for value in values:
            if isinstance(value, Container):
                yield value
        for value in self.overwrites.get(id(obj), {}).values():
            if isinstance(value, Container):
                yield value

    def too_deep(self, root: ObjectValue | ArrayValue) -> bool:
        """References to earlier literals can exceed the syntactic nesting limit."""
        pending = [(root, 1)]
        seen: dict[int, int] = {}
        while pending:
            obj, depth = pending.pop()
            if depth > MAX_DEPTH:
                return True
            if seen.get(id(obj), 0) >= depth:
                continue
            seen[id(obj)] = depth
            pending.extend((v, depth + 1) for v in self.children(obj))
        return False

    def containers(self, root: Container) -> Iterator[Container]:
        """Visit each object reachable through properties or array items once."""
        pending = [root]
        seen = set()
        while pending:
            obj = pending.pop()
            if id(obj) in seen:
                continue
            seen.add(id(obj))
            yield obj
            pending.extend(self.children(obj))

    def store(self, name: str, binding: Binding, scope: Scope) -> None:
        if name in self.pending:
            scope.narrow(name, binding)
            return
        scope.bind(name, binding)
        if isinstance(binding, Value) and isinstance(binding.known, Container):
            for obj in self.containers(binding.known):
                for origin in self.origins[id(obj)]:
                    if origin >= 0:
                        self.aliases.setdefault(origin, set()).add(name)

    def freeze(self, scope: Scope, obj: Argument | None) -> None:
        """Freeze only the receiver, leaving any nested objects writable."""
        if not isinstance(obj, Container):
            return
        origins = self.origins[id(obj)]
        for origin in origins:
            key = f"#frozen@{origin}"
            frozen = Value(None, Literal(1))
            old = scope.lookup(key)
            if len(origins) > 1 and old != frozen:
                frozen = UNKNOWN
            scope.bind(key, frozen)

    def frozen(self, scope: Scope, obj: Container) -> bool | None:
        states = {scope.lookup(f"#frozen@{origin}") for origin in self.origins[id(obj)]}
        if states == {Value(None, Literal(1))}:
            return True
        if states == {Value(None, Literal(0))}:
            return False
        return None

    def merge(self, a: Binding, b: Binding) -> Binding:
        """Keep common properties and each possible object and key location."""
        if a is NULLISH_VALUE or b is NULLISH_VALUE:
            # A nullish argument reaches a call, but a nullish receiver or
            # function cannot be called. Keep the possible target and type.
            other = b if a is NULLISH_VALUE else a
            if other is NULLISH_VALUE or not isinstance(other, Value):
                return other
            if not isinstance(other.known, Container):
                return Value(other.type)
        if not isinstance(a, Value) or not isinstance(b, Value):
            return join_bindings(a, b)
        x, y = a.known, b.known
        if x is y:
            return join_bindings(a, b)
        if isinstance(x, Container) or isinstance(y, Container):
            return Value(join_types(a.type, b.type), self.merge_objects(x, y))
        return join_bindings(a, b)

    def merge_objects(self, x: Argument | None, y: Argument | None) -> Container | None:
        """A property may alias different objects even when their values agree."""
        objects = [v for v in (x, y) if isinstance(v, Container)]
        origins = frozenset().union(*(self.origins[id(obj)] for obj in objects))
        if len(objects) == 1:
            # One path supplies an unknown or missing value.
            origins = origins | {-1}
        left = _properties(x) if isinstance(x, Container) else {}
        right = _properties(y) if isinstance(y, Container) else {}
        common: dict[str, Argument | None] = {}
        for name in left | right:
            a, b = left.get(name), right.get(name)
            if a is not b and (isinstance(a, Container) or isinstance(b, Container)):
                common[name] = self.merge_objects(a, b)
            elif name in left and name in right and a == b:
                common[name] = a
        keys = [
            (name, node, common[name] if value is not None else None)
            for obj in objects
            for name, node, value in self.literals[id(obj)][1]
            if name in common and name in left and name in right
        ]
        if all(isinstance(obj, ArrayValue) for obj in objects):
            return self.merge_arrays(objects, common, origins)
        return self.snapshot(common, list(dict.fromkeys(keys)), origins)

    def merge_arrays(
        self,
        objects: list[Container],
        common: dict[str, Argument | None],
        origins: frozenset[int],
    ) -> ArrayValue | None:
        lengths = frozenset().union(*(self.lengths[id(obj)] for obj in objects))
        holes = frozenset.intersection(
            *(self.nullish_slots[id(obj)] for obj in objects)
        )
        slots = set().union(*(self.overwrites.get(id(obj), {}) for obj in objects))
        writes: dict[str, Argument | None] = {}
        for name in slots:
            values = [self.property_value(obj, name) for obj in objects]
            left = values[0]
            right = values[1] if len(values) == 2 else None
            if left is right:
                writes[name] = left
            elif isinstance(left, Container) or isinstance(right, Container):
                writes[name] = self.merge_objects(left, right)
            else:
                writes[name] = None
        return self.array_snapshot(common, origins, lengths, holes, writes=writes)

    def array_snapshot(
        self,
        properties: dict[str, Argument | None],
        origins: frozenset[int],
        lengths: frozenset[int],
        holes: frozenset[int],
        *,
        writes: dict[str, Argument | None] | None = None,
    ) -> ArrayValue | None:
        items: list[Argument | None] = [None] * max(lengths)
        for name, value in properties.items():
            index = _index(name)
            if index is None:
                return None
            if index >= len(items):
                items.extend([None] * (index + 1 - len(items)))
            items[index] = value
        result = ArrayValue(tuple(items))
        if writes:
            self.overwrites[id(result)] = writes
        if self.too_deep(result):
            self.overwrites.pop(id(result), None)
            return None
        self.lengths[id(result)] = lengths
        self.nullish_slots[id(result)] = holes
        self.literals[id(result)] = (result, [])
        self.origins[id(result)] = origins
        return result

    def snapshot(
        self,
        properties: dict[str, Argument | None],
        keys: list[_ObjectKey],
        origins: frozenset[int],
    ) -> ObjectValue | None:
        result = ObjectValue(tuple(properties.items()))
        if len(properties) > MAX_PROPERTIES or self.too_deep(result):
            return None
        self.literals[id(result)] = (result, keys)
        self.origins[id(result)] = origins
        return result

    def change_object(
        self, scope: Scope, owner: Argument | None, key: _ObjectKey | None = None
    ) -> None:
        """Replace each alias on this path, leaving earlier calls unchanged."""
        if not isinstance(owner, Container):
            return
        if key is None:
            # Unknown code can also mutate objects reached through the argument.
            targets = frozenset().union(
                *(self.origins[id(o)] for o in self.containers(owner))
            )
        else:
            targets = self.origins[id(owner)]
        updated: dict[int, Container | None] = {}

        def rewrite(obj: Container) -> Container | None:
            if id(obj) not in updated:
                origins = self.origins[id(obj)]
                frozen = self.frozen(scope, obj)
                if targets.isdisjoint(origins) or frozen:
                    updated[id(obj)] = self.rewrite_children(obj, rewrite)
                else:
                    changed = self.write_property(obj, key)
                    if changed and (
                        frozen is None or len(targets) != 1 or origins != targets
                    ):
                        changed = self.merge_objects(obj, changed)
                    updated[id(obj)] = changed
            return updated[id(obj)]

        self.rewrite_aliases(scope, targets, rewrite)

    def rewrite_aliases(
        self,
        scope: Scope,
        targets: frozenset[int],
        rewrite: Callable[[Container], Container | None],
    ) -> None:
        names = self.pending.copy()
        for target in targets:
            names.update(self.aliases.get(target, ()))
        for name in sorted(names):
            binding = scope.lookup(name)
            if isinstance(binding, Value) and isinstance(binding.known, Container):
                result = rewrite(binding.known)
                if result is not binding.known:
                    self.store(name, Value(binding.type, result), scope)

    def rewrite_children(
        self, obj: Container, rewrite: Callable[[Container], Container | None]
    ) -> Container | None:
        """Keep enclosing literals and their source keys in sync with nested aliases."""
        changes = {}
        for prop, value in _properties(obj).items():
            if isinstance(value, Container):
                child = rewrite(value)
                if child is not value:
                    changes[prop] = child
        writes = self.overwrites.get(id(obj), {})
        updated = {
            k: rewrite(v) if isinstance(v, Container) else v for k, v in writes.items()
        }
        if not changes and all(updated[k] is v for k, v in writes.items()):
            return obj
        if isinstance(obj, ArrayValue):
            return self.array_snapshot(
                _properties(obj) | changes,
                self.origins[id(obj)],
                self.lengths[id(obj)],
                self.nullish_slots[id(obj)],
                writes=updated,
            )
        keys = [
            (name, node, changes.get(name, value) if value is not None else None)
            for name, node, value in self.literals[id(obj)][1]
        ]
        result = self.snapshot(_properties(obj) | changes, keys, self.origins[id(obj)])
        # A nested write does not add or remove any keys on the parent.
        if result is not None and id(obj) in self.complete_literals:
            self.complete_literals.add(id(result))
        return result

    def write_property(
        self, obj: Container, key: _ObjectKey | None
    ) -> Container | None:
        if key is None:
            return None
        origins = self.origins[id(obj)]
        prop, _, value = key
        properties = _properties(obj)
        if isinstance(obj, ArrayValue):
            index = _index(prop)
            if index is None:
                return None
            lengths = frozenset(max(n, index + 1) for n in self.lengths[id(obj)])
            holes = self.nullish_slots[id(obj)].union(range(len(obj.items), index))
            writes = self.overwrites.get(id(obj), {}).copy()
            if self.shifted(obj, index):
                writes[prop] = value
            else:
                properties[prop] = value
            return self.array_snapshot(
                properties, origins, lengths, holes - {index}, writes=writes
            )
        keys = [k for k in self.literals[id(obj)][1] if k[0] != prop]
        properties[prop] = value
        keys.append(key)
        return self.snapshot(properties, keys, origins)

    def frame(
        self, names: set[str], suffix: int | None, nodes: list[tree_sitter.Node]
    ) -> Frame:
        """A frame for `names`; a function's frame also notes what closures change."""
        if suffix is not None:
            current = next(
                (f for f in reversed(self.frames) if f.function == self.function),
                None,
            )
            captured = current.captured if current else frozenset()
            escaped = current.escaped if current else frozenset()
        else:
            captured, escaped = write_effects(nodes, self.data)
        return Frame(frozenset(names), suffix, self.function, captured, escaped)

    def type_parameters(self, node: tree_sitter.Node) -> tuple[Frame, ...]:
        """
        Declares the type parameters of `node` (`<T>`), which hide types of
        the same name, in a frame of their own; returns the frames before.
        """
        saved = self.frames
        parameters = _field(node, "type_parameters")
        if parameters is not None:
            names = {
                TYPE + self.text(name)
                for parameter in parameters.named_children
                if parameter.type == "type_parameter"
                and (name := _field(parameter, "name")) is not None
            }
            if names:
                frame = self.frame(names, parameters.start_byte, [parameters])
                self.frames = (*self.frames, frame)
        return saved

    # Sites.

    def record(
        self, symbol: Symbol, node: tree_sitter.Node, owner: Evaluated | None = None
    ) -> int | None:
        """
        Records a site at `node`, a member of the value `owner` if known,
        unless in a dry run; returns its index.
        """
        if not self.recording:
            return None
        value = owner.known if owner is not None else None
        field = owner is not None and self.catalog.is_field(symbol)
        self.sites.append(
            UsageSite(
                syntax=Syntax.READ if field else Syntax.REFERENCE,
                target=symbol,
                text=node_text(self.data, node),
                location=Location.from_node(self.file, self.data, node),
                receiver=value if isinstance(value, SiteValue) else None,
            )
        )
        return len(self.sites) - 1

    def named(
        self, symbol: Symbol, node: tree_sitter.Node, owner: Evaluated | None = None
    ) -> Evaluated:
        """
        `node` names the catalog symbol `symbol`, a member of the value
        `owner` if known; its value is the site's.
        """
        site = None
        if self.catalog.declares(symbol):
            site = self.record(symbol, node, owner)
        known = None if site is None else SiteValue(site)
        return Evaluated(symbol, self.catalog.field_type(symbol), known=known)

    def leads(self, owner: Evaluated, member: Symbol | None) -> bool:
        """
        Removes the site of a catalog name that only leads to a member the
        catalogs know (`crypto` and `subtle` in `crypto.subtle.digest`,
        `KeyObject` in `KeyObject.from`): the member is the use. Its site is
        the last one recorded, so no other site refers to it. Returns
        whether it was removed.
        """
        site = owner.known
        if (
            isinstance(owner.referent, Symbol)
            and isinstance(site, SiteValue)
            and site.site == len(self.sites) - 1
            and member is not None
        ):
            self.sites.pop()
            return True
        return False

    def hints(self, values: list[Argument | None]) -> list[str | int | Symbol | None]:
        """
        The argument values that result types can depend on: literals, and
        the symbols of sites (constants).
        """
        hints: list[str | int | Symbol | None] = []
        for value in values:
            if isinstance(value, Literal):
                hints.append(value.value)
            elif isinstance(value, SiteValue):
                hints.append(self.sites[value.site].target)
            else:
                hints.append(None)
        return hints

    # The module, blocks and statements.

    def index_effects(self, root: tree_sitter.Node) -> None:
        """Index operations that need forks or a history of local assignments."""
        descendants = _all(root)
        self.closures = sorted(
            n.start_byte
            for n in descendants
            if n.type in FUNCTIONS or n.type in CLASSES
        )
        self.assignments = sorted(
            node.start_byte
            for node in descendants
            if node.type
            in (
                "assignment_expression",
                "augmented_assignment_expression",
                "update_expression",
                "call_expression",
                "new_expression",
            )
            or (node.type == "unary_expression" and _operator(node) == "delete")
        )

    def program(self, root: tree_sitter.Node) -> None:
        nodes = root.named_children
        self.index_effects(root)
        names = (
            block_names(nodes, self.data)
            | var_names(nodes, self.data)
            | import_names(nodes, self.data)
        )
        scope = Scope(merge=self.merge, local_names=frozenset(names))
        self.frames = (self.frame(names, None, nodes),)
        for node in nodes:
            if node.type == "import_statement":
                self.import_statement(node, scope)
        self.complete(self.block(nodes, scope, hoisted=True))
        self.final = True
        index = 0
        while True:
            # The classes defined so far know their fields' types before
            # any more code runs.
            self.collect_classes()
            if index == len(self.deferred):
                break
            self.deferred[index]()
            index += 1
        self.deferred.clear()

    def block(
        self, nodes: list[tree_sitter.Node], scope: Scope, hoisted: bool = False
    ) -> Steps[bool]:
        """
        Walks statements in `scope`, in a frame of their own unless their
        names are declared already (`hoisted`); returns whether the path
        ended. Statements after the end are still walked for sites, in a
        copy of the scope.
        """
        saved = self.frames
        if not hoisted:
            names = block_names(nodes, self.data)
            if names:
                suffix = nodes[0].start_byte if nodes else 0
                self.frames = (*self.frames, self.frame(names, suffix, nodes))
        yield from self.hoist(nodes, scope)
        ended = False
        dead: Scope | None = None
        for node in nodes:
            if not ended:
                ended = yield from self.statement(node, scope)
                continue
            if dead is None:
                dead = scope.fork()
            exits = self.breakable, self.loops
            self.breakable, self.loops = [_Exits()], [_Exits()]
            yield from self.statement(node, dead)
            self.breakable, self.loops = exits
        self.frames = saved
        return ended

    def hoist(self, nodes: list[tree_sitter.Node], scope: Scope) -> Steps[None]:
        """Binds the functions that `nodes` declare, which exist from the start."""
        for statement in nodes:
            node = statement
            if node.type == "export_statement":
                node = _field(node, "declaration") or node
            if node.type in ("function_declaration", "generator_function_declaration"):
                function = yield from self.define_function(node, scope)
                if (name := _field(node, "name")) is not None:
                    self.bind(self.text(name), function, scope)

    def statement(self, node: tree_sitter.Node, scope: Scope) -> Steps[bool]:
        """Walks a statement; returns whether the path ends in it."""
        kind = node.type
        if kind == "expression_statement":
            for child in node.named_children:
                if child.type == "internal_module":
                    body = _field(child, "body")
                    yield from _nested(self.block(_statements(body), scope))
                else:
                    yield from self.evaluate(child, scope)
            return False
        if kind in ("lexical_declaration", "variable_declaration"):
            yield from self.declaration(node, scope)
            return False
        if kind in (
            "statement_block",
            "if_statement",
            "switch_statement",
            "for_statement",
            "for_in_statement",
            "while_statement",
            "do_statement",
            "try_statement",
            "labeled_statement",
        ):
            return (yield from _nested(self.compound(node, scope)))
        if kind == "return_statement":
            returned: Type | None = None
            for child in node.named_children:
                returned = (yield from self.evaluate(child, scope)).type
            if self.returns is not None:
                self.returns.append(returned)
            return True
        if kind == "throw_statement":
            yield from self.walk(node, scope)
            return True
        if kind in ("break_statement", "continue_statement"):
            label = _field(node, "label")
            enclosing = self.breakable if kind == "break_statement" else self.loops
            exits: _Exits | None = None
            if label is not None:
                exits = self.labels.get(self.text(label))
            elif enclosing:
                exits = enclosing[-1]
            if exits is not None:
                target = exits.breaks if kind == "break_statement" else exits.continues
                target.append(scope.fork())
            return True
        if kind in CLASSES:
            yield from self.class_declaration(node, scope)
            return False
        if kind in ("function_declaration", "generator_function_declaration"):
            return False  # hoisted
        if kind == "import_statement":
            return False  # hoisted
        if kind == "import_alias":
            yield from self.import_alias(node, scope)
            return False
        if kind == "export_statement":
            return (yield from self.export_statement(node, scope))
        if kind in ("type_alias_declaration", "interface_declaration"):
            yield from self.type_declaration(node, scope)
            return False
        if kind == "ambient_declaration":
            # `declare …` declares names for the type checker only: its
            # types are type references, and its variables have their types.
            inner = node.named_children[0] if node.named_children else None
            if inner is not None and inner.type in (
                "lexical_declaration",
                "variable_declaration",
            ):
                yield from self.declaration(inner, scope)
            else:
                yield from self.annotations(node, scope)
            return False
        if kind in (
            "comment",
            "empty_statement",
            "debugger_statement",
            "hash_bang_line",
        ):
            return False
        yield from self.walk(node, scope)
        return False

    def compound(self, node: tree_sitter.Node, scope: Scope) -> Steps[bool]:
        """Walks a statement that contains statements; returns whether the path ends."""
        kind = node.type
        if kind == "statement_block":
            return (yield from self.block(node.named_children, scope))
        if kind == "if_statement":
            return (yield from self.if_statement(node, scope))
        if kind == "switch_statement":
            return (yield from self.switch_statement(node, scope))
        if kind == "for_statement":
            return (yield from self.for_statement(node, scope))
        if kind == "for_in_statement":
            return (yield from self.for_in_statement(node, scope))
        if kind == "while_statement":
            return (yield from self.while_statement(node, scope))
        if kind == "do_statement":
            return (yield from self.do_statement(node, scope))
        if kind == "try_statement":
            return (yield from self.try_statement(node, scope))
        return (yield from self.labeled_statement(node, scope))

    # Imports and exports.

    def import_statement(self, node: tree_sitter.Node, scope: Scope) -> None:
        path = specifier(_field(node, "source"), self.data)
        for clause in node.named_children:
            if clause.type == "import_require_clause":
                source = specifier(_field(clause, "source"), self.data)
                if clause.named_children:
                    name = self.text(clause.named_children[0])
                    self.bind(name, self.module(source), scope)
            if clause.type != "import_clause" or path is None:
                continue
            for part in clause.named_children:
                if part.type == "identifier":
                    self.bind(self.text(part), self.default_import(path), scope)
                elif part.type == "namespace_import" and part.named_children:
                    name = self.text(part.named_children[-1])
                    self.bind(name, self.module(path), scope)
                elif part.type == "named_imports":
                    for item in part.named_children:
                        imported = _field(item, "name")
                        bound = _field(item, "alias") or imported
                        if item.type != "import_specifier" or imported is None:
                            continue
                        assert bound is not None
                        member = self.module_member(path, self.text(imported))
                        self.bind(self.text(bound), member, scope)

    def module(self, path: str | None) -> Binding:
        """What a name bound to the module `path` refers to."""
        if path is None or is_relative(path):
            # A module of the scanned project, or one named at run time.
            return UNKNOWN
        return Module(frozenset({path}))

    def default_import(self, path: str) -> Binding:
        """
        `import x from "m"`: the module's default export if a catalog lists
        one, and otherwise the module (CommonJS modules and Node's built-in
        modules export their names as the default object).
        """
        if is_relative(path):
            return UNKNOWN
        symbol = Symbol("default", frozenset({path}))
        if self.catalog.declares(symbol):
            return symbol
        return Module(frozenset({path}))

    def module_member(self, path: str, name: str) -> Binding:
        if is_relative(path):
            return UNKNOWN
        if name == "default":
            return self.default_import(path)
        return Symbol(name, frozenset({path}))

    def import_alias(self, node: tree_sitter.Node, scope: Scope) -> Steps[None]:
        """TypeScript's `import x = require("m")` and `import H = ns.Name`."""
        children = node.named_children
        if len(children) < 2:
            return
        name, value = self.text(children[0]), children[1]
        if value.type == "identifier":
            binding = self.lookup(self.text(value), scope)[1]
            self.bind(name, binding or UNKNOWN, scope)
            return
        if value.type == "nested_identifier":
            parts = self.text(value).replace(" ", "").split(".")
            binding = self.lookup(parts[0], scope)[1]
            for part in parts[1:]:
                if isinstance(binding, Module):
                    binding = Symbol(part, binding.paths)
                elif isinstance(binding, Symbol):
                    member = find_member(self.catalog, binding, part, SEPARATOR)
                    binding = member or UNKNOWN
                else:
                    binding = UNKNOWN
            self.bind(name, binding or UNKNOWN, scope)
            return
        yield from self.walk(node, scope)

    def export_statement(self, node: tree_sitter.Node, scope: Scope) -> Steps[bool]:
        declaration = _field(node, "declaration")
        if declaration is not None:
            return (yield from self.statement(declaration, scope))
        source = specifier(_field(node, "source"), self.data)
        for child in node.named_children:
            if child.type == "export_clause":
                for item in child.named_children:
                    name = _field(item, "name")
                    if item.type != "export_specifier" or name is None:
                        continue
                    if source is not None:
                        member = self.module_member(source, self.text(name))
                        if isinstance(member, Symbol):
                            self.named(member, name)
                    elif name.type == "identifier":
                        yield from self.evaluate(name, scope)
            elif child.type not in ("namespace_export", "string", "comment"):
                if child is not _field(node, "source"):
                    yield from self.evaluate(child, scope)
        return False

    # Declarations and assignments.

    def declaration(self, node: tree_sitter.Node, scope: Scope) -> Steps[None]:
        """`let`, `const` and `var` declarations."""
        constant = any(child.type == "const" for child in node.children)
        for declarator in node.named_children:
            if declarator.type != "variable_declarator":
                continue
            target = _field(declarator, "name")
            annotation = _field(declarator, "type")
            value = _field(declarator, "value")
            declared: Type | None = None
            if annotation is not None:
                declared = yield from self.annotation(annotation, scope)
            if target is None:
                continue
            if value is None:
                if annotation is not None and target.type == "identifier":
                    # `let k: T;` says what `k` holds once it is assigned.
                    self.bind(self.text(target), Value(declared), scope)
                elif target.type == "identifier":
                    # Undefined, which no library code can be used as.
                    self.bind(self.text(target), NULLISH_VALUE, scope)
                continue
            evaluated = yield from self.evaluate_as(value, scope, declared)
            if annotation is not None:
                evaluated = Evaluated(None, declared, evaluated.known)
            if not constant and target.type == "identifier":
                evaluated = dataclasses.replace(
                    evaluated, known=self.variable_known(evaluated.known)
                )
            yield from self.assign(target, evaluated, scope, value)

    def variable_known(self, known: Argument | None) -> Argument | None:
        """The known value a variable keeps: assignments rebind it on their path."""
        return known

    def assign(
        self,
        target: tree_sitter.Node,
        value: Evaluated,
        scope: Scope,
        source: tree_sitter.Node | None = None,
    ) -> Steps[None]:
        """
        Binds the names in `target` (a name or a pattern) to `value`, the
        value of `source` if known.
        """
        target = _unwrap(target)
        kind = target.type
        if kind in ("identifier", "shorthand_property_identifier_pattern"):
            name = self.text(target)
            if source is not None and _unwrap(source).type in ("null", "undefined"):
                self.bind(name, NULLISH_VALUE, scope)
                return
            frame = self.frame_of(name)
            if frame and name in frame.escaped and isinstance(value.known, Container):
                self.change_object(scope, value.known)
                value = dataclasses.replace(value, known=None)
            self.bind(name, self.binding(value), scope)
            return
        if kind in ("member_expression", "subscript_expression"):
            yield from self.assign_member(target, value, scope)
            return
        if kind == "object_pattern":
            yield from self.destructure(target, value, scope)
            return
        if kind == "array_pattern":
            yield from self.destructure_array(target, value.known, scope)
            return
        if kind == "rest_pattern":
            for child in target.named_children:
                yield from self.assign(child, NOTHING, scope)
            return
        yield from self.walk(target, scope)

    def pending_aliases(
        self,
        node: tree_sitter.Node,
        scope: Scope,
        properties: dict[str, Argument | None],
        step: Steps[T],
    ) -> Steps[T]:
        """Let ordinary alias updates reach references held during evaluation."""
        # A pattern can write a member without an assignment expression.
        if not properties or (
            node.type
            not in (
                "member_expression",
                "subscript_expression",
                "object_pattern",
                "array_pattern",
            )
            and not self.assigns(node)
        ):
            return (yield from step)
        pending = {}
        for prop, value in properties.items():
            if isinstance(value, Container):
                key = f"#pending@{node.start_byte}:{prop}"
                self.pending.add(key)
                scope.narrow(key, Value(None, value))
                pending[prop] = key
        result = yield from step
        for prop, key in pending.items():
            binding = scope.get(key)
            properties[prop] = binding.known if isinstance(binding, Value) else None
            scope.unbind(key)
            self.pending.remove(key)
        return result

    def copied_properties(
        self, source: Container, previous: dict[str, Argument | None]
    ) -> dict[str, Argument | None]:
        """Copy nested references and literal values from definite object keys."""
        if not isinstance(source, ArrayValue) or not self.shifted(source, MAX_ITEMS):
            complete = id(source) in self.complete_literals
            return {
                k: v
                for k, v in _properties(source).items()
                if isinstance(v, Container) or (complete and isinstance(v, Literal))
            }
        end = len(source.items)
        copied = {str(i): self.property_value(source, str(i)) for i in range(end)}
        # A longer spread can shift the same suffix to any remaining index.
        # Avoid filling the object with placeholders if it has no such aliases.
        tail = self.possible_element(source, str(end)).known
        if tail is not None:
            copied.update((str(i), tail) for i in range(end, MAX_ITEMS))
        for name in previous:
            if name.isdecimal():
                copied.setdefault(name, tail)
        return {k: v for k, v in copied.items() if isinstance(v, Container)}

    def copy_indices(
        self, source: ArrayValue, origin: int, scope: Scope
    ) -> ObjectValue | None:
        """Share the expansion of a shifted suffix across shallow copies."""
        cached = self.indexed_copies.get(id(source))
        if cached is None:
            result = self.snapshot(
                self.copied_properties(source, {}), [], frozenset({origin})
            )
            if result is None:
                self.change_object(scope, source)
                return None
            self.indexed_copies[id(source)] = result
        else:
            result = ObjectValue(cached.properties)
            self.literals[id(result)] = (result, [])
            self.origins[id(result)] = frozenset({origin})
        scope.bind(f"#frozen@{origin}", Value(None, Literal(0)))
        return result

    def rest_object(
        self,
        node: tree_sitter.Node,
        scope: Scope,
        source: Argument | None,
        excluded: set[str | None],
    ) -> None:
        """A rest binding is a fresh object without the destructured keys."""
        copy = None
        if isinstance(source, Container) and None not in excluded:
            properties = self.copied_properties(source, {})
            for name in excluded:
                if name is not None:
                    properties.pop(name, None)
            copy = self.snapshot(properties, [], frozenset({node.start_byte}))
        if copy is None:
            self.change_object(scope, source)
        else:
            scope.bind(f"#frozen@{node.start_byte}", Value(None, Literal(0)))
        for name in pattern_names(node, self.data):
            self.bind(name, Value(None, copy), scope)

    def destructure_array(
        self, pattern: tree_sitter.Node, source: Argument | None, scope: Scope
    ) -> Steps[None]:
        """Read each slot after effects from the preceding pattern elements."""
        pending = {"source": source}
        for index, child in enumerate(_elements(pattern)):
            if child is None:
                continue
            array = pending["source"]
            if not isinstance(array, ArrayValue) or child.type == "rest_pattern":
                self.change_object(scope, array)
                pending["source"] = None
                array = None
            name = str(index)
            item = self.property_value(array, name) if array is not None else None
            member = Evaluated(known=item) if isinstance(item, Container) else NOTHING
            inner = child
            if child.type == "assignment_pattern":
                inner = _field(child, "left") or child
                if (default := _field(child, "right")) is not None:
                    member = yield from self.pattern_default(
                        default, scope, pending, member, name=name
                    )
            yield from self.pending_aliases(
                inner, scope, pending, self.assign(inner, member, scope)
            )

    def destructure(
        self, pattern: tree_sitter.Node, value: Evaluated, scope: Scope
    ) -> Steps[None]:
        """
        `{ a, b: c, d = e, ...rest } = value`: each name is a member of the
        value: of a module, the name it exports; of a value of a catalog
        type, the field it reads (a site).
        """
        removed = False
        excluded: set[str | None] = set()
        for child in pattern.named_children:
            if child.type == "rest_pattern":
                self.rest_object(child, scope, value.known, excluded)
                continue
            key, inner, default = _pattern_entry(child)
            if key is None or inner is None:
                continue
            name = self.property_name(key)
            excluded.add(name)
            member = NOTHING
            if name is not None:
                member, removed = self.member_of(value, name, key, removed)
            elif key.type == "computed_property_name":
                yield from self.walk(key, scope)
            pending = {"source": value.known}
            if default is not None:
                member = yield from self.pattern_default(
                    default, scope, pending, member, name=name
                )
            # A nested pattern can run its own defaults or write a member.
            yield from self.pending_aliases(
                inner, scope, pending, self.assign(inner, member, scope)
            )
            if pending["source"] is not value.known:
                value = dataclasses.replace(value, known=pending["source"])

    def pattern_default(
        self,
        default: tree_sitter.Node,
        scope: Scope,
        pending: dict[str, Argument | None],
        member: Evaluated,
        *,
        name: str | None,
    ) -> Steps[Evaluated]:
        """A later write through the binding can affect either possible reference."""
        runs = self.default_runs(pending["source"], name)
        other = yield from self.pending_aliases(
            default, scope, pending, self.default_value(default, scope, runs)
        )
        known = other.known if runs else member.known
        if runs is None:
            merged = self.merge(Value(None, member.known), Value(None, other.known))
            known = merged.known if isinstance(merged, Value) else None
        if not isinstance(known, Container):
            known = None
        return Evaluated(None, join_types(member.type, other.type), known)

    def defined(self, value: Argument | None) -> bool:
        """A possible reference can still be undefined on another path."""
        return isinstance(value, Literal) or (
            isinstance(value, Container) and -1 not in self.origins[id(value)]
        )

    def default_runs(self, source: Argument | None, name: str | None) -> bool | None:
        """A missing own key can still have a value on the prototype."""
        if isinstance(source, ArrayValue) and name is not None:
            return self.array_default(source, name)
        if not isinstance(source, ObjectValue) or name is None:
            return None
        props = dict(source.properties)
        if self.defined(props.get(name)):
            return False
        if name in props or id(source) not in self.complete_literals:
            return None
        if "__proto__" not in props:
            return name not in OBJECT_PROTOTYPE
        return self.prototype_default(source, name)

    def array_default(self, array: ArrayValue, name: str) -> bool | None:
        """Only an absent or undefined element takes the default."""
        index = _index(name)
        if (
            index is None
            or -1 in self.origins[id(array)]
            or self.uncertain_index(array, name)
        ):
            return None
        if index >= len(array.items):
            return True
        if self.defined(self.property_value(array, name)):
            return False
        return self.array_defaults.get(id(array), {}).get(index)

    def prototype_default(self, source: ObjectValue, name: str) -> bool | None:
        """Limit explicit prototypes to null and known data properties."""
        for prop, key, value in self.literals[id(source)][1]:
            if prop != "__proto__" or not key.parent or key.parent.type != "pair":
                continue
            prototype = _field(key.parent, "value")
            if prototype is not None and _unwrap(prototype).type == "null":
                return True
            if (
                isinstance(value, ObjectValue)
                and id(value) in self.complete_literals
                and isinstance(dict(value.properties).get(name), Literal)
            ):
                return False
        return None

    def default_value(
        self,
        node: tree_sitter.Node,
        scope: Scope,
        runs: bool | None,
    ) -> Steps[Evaluated]:
        """Only a missing or undefined property runs a destructuring default."""
        if runs:
            return (yield from self.evaluate(node, scope))
        taken = scope.fork()
        result = yield from self.evaluate(node, taken)
        if runs is None:
            scope.join([scope, taken])
        return result

    def member_of(
        self, owner: Evaluated, name: str, node: tree_sitter.Node, removed: bool
    ) -> tuple[Evaluated, bool]:
        """
        A destructured member: of a module, what it exports (no site, as for
        an import); otherwise the member's site, the owner's site removed
        once if it only leads to its members.
        """
        if isinstance(owner.referent, Module):
            paths = sorted(owner.referent.paths)
            members = [self.module_member(p, name) for p in paths]
            symbols = [m for m in members if isinstance(m, Symbol)]
            if symbols:
                symbol = Symbol(name, frozenset().union(*(s.modules for s in symbols)))
                if self.catalog.is_type(symbol) or not self.catalog.field_type(symbol):
                    return Evaluated(symbol), removed
                return Evaluated(symbol, self.catalog.field_type(symbol)), removed
            return NOTHING, removed
        if not removed:
            found = self.catalog_member(owner, name)
            removed = self.leads(owner, found)
            if removed:
                owner = dataclasses.replace(owner, known=None)
        return self.member(owner, name, node), removed

    def catalog_member(self, owner: Evaluated, name: str) -> Symbol | None:
        """The catalog member `name` of what `owner` names or holds, if any."""
        referent = owner.referent
        if isinstance(referent, Symbol) and self.catalog.is_type(referent):
            found = find_member(self.catalog, referent, name, SEPARATOR)
            if found is not None or not isinstance(owner.type, Symbol):
                return found
        if isinstance(owner.type, Symbol):
            return find_member(self.catalog, owner.type, name, SEPARATOR)
        return None

    def binding(self, value: Evaluated) -> Binding:
        """What a name assigned `value` refers to."""
        referent = value.referent
        if isinstance(referent, (Module, LocalType, LocalFunction)):
            return referent
        if isinstance(referent, Symbol) and (
            self.catalog.is_type(referent) or not self.catalog.is_field(referent)
        ):
            # A function or class named without calling it: an alias.
            return referent
        return Value(value.type, value.known)

    def assign_member(
        self,
        target: tree_sitter.Node,
        value: Evaluated,
        scope: Scope,
        *,
        right: tree_sitter.Node | None = None,
        operator: str = "=",
    ) -> Steps[Evaluated]:
        """Resolve the destination before any side effects of the right operand."""
        operand = _field(target, "object")
        if operand is None:
            return NOTHING
        owner = yield from self.evaluate(operand, scope)
        name = yield from self.member_name(target, scope)
        key = _field(target, "property") or _field(target, "index")
        if right is not None:
            if operator in ("??=", "||=", "&&=") and isinstance(owner.known, Container):
                return (
                    yield from self.logical_member(
                        owner, name, key, scope, right=right, operator=operator
                    )
                )
            evaluated = yield from self.right_operand(right, scope, operator)
            if operator == "=":
                value = evaluated
        if not self.write_member(scope, owner, name, key, value.known):
            return value
        assert name is not None
        local = self.collecting
        if local is not None and owner.type is local and operand.type == "this":
            self.assigned_fields.setdefault(name, []).append(value.type)
        if self.leads(owner, self.catalog_member(owner, name)):
            owner = dataclasses.replace(owner, known=None)
        member = self.member(owner, name, target)
        # A field that is written carries the value it is given.
        self.carry(member, value.known, key=key)
        return value

    def accessor(
        self, method: tree_sitter.Node, owner: int | LocalType, name: str | None
    ) -> str | None:
        """Register a setter on the literal or class that defines it."""
        kind = next((c.type for c in method.children if c.type in ("get", "set")), None)
        if kind == "set":
            self.setters.setdefault(owner, set()).add(name)
        return kind

    def has_setter(self, receiver: Evaluated, name: str | None) -> bool:
        if not self.setters:
            return False
        owners: list[int | LocalType] = []
        if isinstance(receiver.type, LocalType):
            owners.append(receiver.type)
        if isinstance(receiver.known, ObjectValue):
            owners.extend(self.origins[id(receiver.known)])
        for owner in owners:
            keys = self.setters.get(owner)
            if keys and (name is None or None in keys or name in keys):
                return True
        return False

    def write_member(
        self,
        scope: Scope,
        receiver: Evaluated,
        name: str | None,
        key: tree_sitter.Node | None,
        value: Argument | None,
    ) -> bool:
        """Update aliases and report whether the destination is known."""
        owner = receiver.known
        if self.has_setter(receiver, name):
            self.change_object(scope, value)
            self.change_object(scope, owner)
            return False
        if isinstance(owner, ArrayValue) and (name is None or _index(name) is None):
            self.change_object(scope, value)
            name = None
        if isinstance(owner, ObjectValue) and len(owner.properties) >= MAX_PROPERTIES:
            if name not in dict(owner.properties):
                self.change_object(scope, value)
                name = None
        self.change_object(scope, owner, (name, key, value) if name and key else None)
        return name is not None

    def logical_member(
        self,
        receiver: Evaluated,
        name: str | None,
        key: tree_sitter.Node | None,
        scope: Scope,
        *,
        right: tree_sitter.Node,
        operator: str,
    ) -> Steps[Evaluated]:
        """Take the assignment path only when the old property permits it."""
        owner = receiver.known
        old = (
            self.property_value(owner, name)
            if isinstance(owner, Container) and name
            else None
        )
        taken = self.logical_write(owner, name, old, operator)
        path = scope if taken else scope.fork()
        value = yield from self.evaluate(right, path)
        if taken is False:
            return Evaluated(known=old)
        self.write_member(path, receiver, name, key, value.known)
        if taken:
            return value
        scope.join([scope, path])
        merged = self.merge(Value(None, old), Value(value.type, value.known))
        return Evaluated(known=merged.known) if isinstance(merged, Value) else NOTHING

    def logical_write(
        self,
        owner: Argument | None,
        name: str | None,
        old: Argument | None,
        operator: str,
    ) -> bool | None:
        if self.uncertain_index(owner, name):
            return None
        if (
            isinstance(owner, ArrayValue)
            and name
            and (index := _index(name)) is not None
        ):
            if index >= len(owner.items) or index in self.nullish_slots[id(owner)]:
                return operator != "&&="
        if isinstance(old, Container) and -1 not in self.origins[id(old)]:
            return operator == "&&="
        if isinstance(old, Literal):
            return operator != "??=" and bool(old.value) == (operator == "&&=")
        return None

    def carry(
        self,
        field: Evaluated,
        value: Argument | None,
        *,
        key: tree_sitter.Node | None = None,
    ) -> None:
        """Gives the site of a field the value written to it, as argument 1."""
        site = field.known
        if isinstance(site, SiteValue):
            destination = self.sites[site.site]
            syntax = Syntax.WRITE
            if self.catalog.is_field(destination.target):
                syntax = Syntax.PROPERTY_WRITE
                if key is not None:
                    self.typed_keys[_key(key)] = site.site
            self.sites[site.site] = dataclasses.replace(
                destination,
                arguments=(value,) if value is not None else (),
                syntax=syntax,
            )

    def member_name(self, node: tree_sitter.Node, scope: Scope) -> Steps[str | None]:
        """The name of the member `x.name` or `x["name"]` names, if known."""
        if node.type == "member_expression":
            name = _field(node, "property")
            return None if name is None else self.property_name(name)
        index = _field(node, "index")
        if index is None:
            return None
        value = yield from self.evaluate(index, scope)
        if isinstance(value.known, Literal):
            return str(value.known.value)
        return None

    def property_name(self, key: tree_sitter.Node) -> str | None:
        """The name an object key or pattern key gives: `a`, `"a"`, `1`."""
        if key.type in (
            "property_identifier",
            "shorthand_property_identifier",
            "shorthand_property_identifier_pattern",
            "private_property_identifier",
            "identifier",
        ):
            name = self.text(key)
            return string_value(f'"{name}"') if "\\" in name else name
        if key.type == "string":
            return string_value(self.text(key))
        if key.type == "number":
            number = integer_value(self.text(key))
            return None if number is None else str(number)
        return None

    def type_declaration(self, node: tree_sitter.Node, scope: Scope) -> Steps[None]:
        """`type A = T` (an alias of a catalog type), `interface I extends T`."""
        name = _field(node, "name")
        saved = self.type_parameters(node)
        if node.type == "type_alias_declaration":
            value = _field(node, "value")
            found = None
            if value is not None:
                found = yield from self.annotation(value, scope)
            self.frames = saved
            if name is not None:
                self.bind(TYPE + self.text(name), found or UNKNOWN, scope)
            return
        local = LocalType(self.text(name) if name is not None else "")
        for child in node.named_children:
            if child.type == "extends_type_clause":
                for base in child.named_children:
                    found = yield from self.annotation(base, scope)
                    if found is not None:
                        local.embedded.append(found)
            elif child.type in ("object_type", "interface_body"):
                yield from self.annotations(child, scope)
        self.frames = saved
        if name is not None:
            self.bind(TYPE + self.text(name), local, scope)

    # Compound statements.

    def if_statement(self, node: tree_sitter.Node, scope: Scope) -> Steps[bool]:
        if (condition := _field(node, "condition")) is not None:
            yield from self.evaluate(condition, scope)
        taken = scope.fork()
        branches: list[Scope] = []
        if not (yield from self.block(_statements(_field(node, "consequence")), taken)):
            branches.append(taken)
        otherwise = scope.fork()
        alternative = _field(node, "alternative")
        if alternative is None:
            branches.append(otherwise)
        elif not (yield from self.block(_statements(alternative), otherwise)):
            branches.append(otherwise)
        scope.join(branches)
        return not branches

    def entry(self, scope: Scope, nodes: list[tree_sitter.Node]) -> Scope:
        """
        A fork of `scope` in which the names that `nodes` assign are unknown:
        the state at the start of a loop's iteration, which sees what earlier
        iterations bound.
        """
        entry = scope.fork()
        assigned, mutated = write_effects(nodes, self.data, include_immediate=True)
        for name in mutated:
            _, binding = self.lookup(name, entry)
            if isinstance(binding, Value):
                self.change_object(entry, binding.known)
        names = assigned | var_names(nodes, self.data)
        for name in sorted(names):
            frame = self.frame_of(name)
            if frame is not None:
                entry.forget(frame.key(name))
        return entry

    def loop(
        self,
        body: tree_sitter.Node | None,
        scope: Scope,
        entry: Scope,
        exits: list[Scope],
        label: _Exits | None = None,
    ) -> Steps[list[Scope]]:
        """
        Walks a loop's body from `entry`; returns the states in which the
        loop ends: `exits`, and its `break`s. Also the end of an iteration
        when `exits` is None (a `do` loop, whose condition comes after).
        """
        loop = label or _Exits()
        self.loops.append(loop)
        self.breakable.append(loop)
        ended = yield from self.block(_statements(body), entry)
        self.breakable.pop()
        self.loops.pop()
        ends = [] if ended else [entry]
        return [*exits, *ends, *loop.continues, *loop.breaks]

    def for_statement(
        self, node: tree_sitter.Node, scope: Scope, label: _Exits | None = None
    ) -> Steps[bool]:
        saved = self.frames
        initializer = _field(node, "initializer")
        if initializer is not None and initializer.type == "lexical_declaration":
            names = set(declarator_names(initializer, self.data))
            self.frames = (*self.frames, self.frame(names, node.start_byte, [node]))
        if initializer is not None:
            if initializer.type in ("lexical_declaration", "variable_declaration"):
                yield from self.declaration(initializer, scope)
            else:
                yield from self.evaluate(initializer, scope)
        condition = _field(node, "condition")
        increment = _field(node, "increment")
        body = _field(node, "body")
        parts = [n for n in (body, condition, increment) if n is not None]
        entry = self.entry(scope, parts)
        if condition is not None and condition.type != "empty_statement":
            yield from self.walk(condition, entry)
        forever = condition is None or self.text(condition).strip(" ;") in ("", "true")
        exits = [] if forever else [entry.fork()]
        branches = yield from self.loop(body, scope, entry, exits, label)
        if increment is not None:
            after = entry.fork()
            yield from self.evaluate(increment, after)
        self.frames = saved
        scope.join(branches)
        return not branches

    def for_in_statement(
        self, node: tree_sitter.Node, scope: Scope, label: _Exits | None = None
    ) -> Steps[bool]:
        element = NOTHING
        if (right := _field(node, "right")) is not None:
            iterable = yield from self.evaluate(right, scope)
            if _operator(node) == "of" and isinstance(iterable.known, ArrayValue):
                element = self.possible_element(iterable.known, None)
        saved = self.frames
        kind = _field(node, "kind")
        left = _field(node, "left")
        if kind is not None and kind.type in ("let", "const") and left is not None:
            names = set(pattern_names(left, self.data))
            self.frames = (*self.frames, self.frame(names, node.start_byte, [node]))
        body = _field(node, "body")
        entry = self.entry(scope, [n for n in (body, left) if n is not None])
        if left is not None:
            yield from self.assign(left, element, entry)
        branches = yield from self.loop(body, scope, entry, [scope.fork()], label)
        self.frames = saved
        scope.join(branches)
        return not branches

    def while_statement(
        self, node: tree_sitter.Node, scope: Scope, label: _Exits | None = None
    ) -> Steps[bool]:
        condition = _field(node, "condition")
        body = _field(node, "body")
        entry = self.entry(scope, [n for n in (body, condition) if n is not None])
        if condition is not None:
            yield from self.evaluate(condition, entry)
        forever = condition is not None and _unwrap(condition).type == "true"
        exits = [] if forever else [entry.fork()]
        branches = yield from self.loop(body, scope, entry, exits, label)
        scope.join(branches)
        return not branches

    def do_statement(
        self, node: tree_sitter.Node, scope: Scope, label: _Exits | None = None
    ) -> Steps[bool]:
        condition = _field(node, "condition")
        body = _field(node, "body")
        entry = self.entry(scope, [n for n in (body, condition) if n is not None])
        loop = label or _Exits()
        self.loops.append(loop)
        self.breakable.append(loop)
        ended = yield from self.block(_statements(body), entry)
        self.breakable.pop()
        self.loops.pop()
        ends = ([] if ended else [entry]) + loop.continues
        after = scope.fork()
        after.join(ends)
        if condition is not None and ends:
            yield from self.evaluate(condition, after)
        branches = ([after] if ends else []) + loop.breaks
        scope.join(branches)
        return not branches

    def switch_statement(self, node: tree_sitter.Node, scope: Scope) -> Steps[bool]:
        if (value := _field(node, "value")) is not None:
            yield from self.evaluate(value, scope)
        body = _field(node, "body")
        cases = [] if body is None else body.named_children
        saved = self.frames
        statements = [
            s
            for case in cases
            for s in _fields_named(case, "body")
            if case.type != "comment"
        ]
        names = block_names(statements, self.data)
        if names and body is not None:
            self.frames = (*self.frames, self.frame(names, body.start_byte, statements))
        exits = _Exits()
        self.breakable.append(exits)
        branches: list[Scope] = []
        # The state that falls through from the case before.
        carry: Scope | None = None
        default = False
        for case in cases:
            if case.type not in ("switch_case", "switch_default"):
                continue
            default = default or case.type == "switch_default"
            entry = scope.fork()
            if carry is not None:
                entry.join([entry.fork(), carry])
            if (test := _field(case, "value")) is not None:
                yield from self.evaluate(test, entry)
            ended = yield from self.block(
                _fields_named(case, "body"), entry, hoisted=True
            )
            carry = None if ended else entry
        self.breakable.pop()
        self.frames = saved
        if carry is not None:
            branches.append(carry)
        if not default:
            branches.append(scope.fork())
        branches += exits.breaks
        scope.join(branches)
        return not branches

    def try_statement(self, node: tree_sitter.Node, scope: Scope) -> Steps[bool]:
        body = scope.fork(trace=True)
        body_ended = yield from self.block(_statements(_field(node, "body")), body)
        # An exception can come from any point of the body: a name it binds
        # holds its value from before the statement or any value the body
        # gave it.
        handler_entry = scope.fork()
        for name, binding in body.trace().items():
            before = scope.lookup(name)
            joined = binding if before is None else self.merge(before, binding)
            handler_entry.narrow(name, joined)
        normal: list[Scope] = [] if body_ended else [body]
        handler = _field(node, "handler")
        if handler is not None:
            caught = handler_entry.fork()
            if not (yield from self.catch_clause(handler, caught)):
                normal.append(caught)
        final = _field(node, "finalizer")
        if final is None:
            scope.join(normal)
            return not normal
        statements = _statements(final)
        # `finally` also runs when an exception leaves the statement, from
        # any point of the body; on that path the statement ends there. So
        # its sites are found in the join of all paths, and the state after
        # the statement in the join of the paths that continue.
        everywhere = scope.fork()
        everywhere.join([*normal, handler_entry])
        if (yield from self.block(statements, everywhere)) or not normal:
            scope.join([])
            return True
        after = scope.fork()
        after.join(normal)
        recording = self.recording
        self.recording = False
        yield from self.block(statements, after)
        self.recording = recording
        scope.join([after])
        return False

    def catch_clause(self, clause: tree_sitter.Node, scope: Scope) -> Steps[bool]:
        saved = self.frames
        parameter = _field(clause, "parameter")
        if parameter is not None:
            names = set(pattern_names(parameter, self.data))
            self.frames = (*self.frames, self.frame(names, clause.start_byte, [clause]))
            yield from self.assign(parameter, NOTHING, scope)
        if (annotation := _field(clause, "type")) is not None:
            yield from self.annotation(annotation, scope)
        ended = yield from self.block(_statements(_field(clause, "body")), scope)
        self.frames = saved
        return ended

    def labeled_statement(self, node: tree_sitter.Node, scope: Scope) -> Steps[bool]:
        label = _field(node, "label")
        body = _field(node, "body")
        if body is None:
            return False
        exits = _Exits()
        if label is not None:
            self.labels[self.text(label)] = exits
        if body.type == "for_statement":
            return (yield from self.for_statement(body, scope, exits))
        if body.type == "for_in_statement":
            return (yield from self.for_in_statement(body, scope, exits))
        if body.type == "while_statement":
            return (yield from self.while_statement(body, scope, exits))
        if body.type == "do_statement":
            return (yield from self.do_statement(body, scope, exits))
        inner = scope.fork()
        ended = yield from self.block(_statements(body), inner)
        branches = ([] if ended else [inner]) + exits.breaks
        scope.join(branches)
        return not branches

    # Functions and classes.

    def define_function(self, node: tree_sitter.Node, scope: Scope) -> Steps[Function]:
        """
        Defines the function `node`: walks its annotations, which TypeScript
        evaluates where it is defined, and schedules its body, which runs
        later.
        """
        saved = self.type_parameters(node)
        parameters = _field(node, "parameters") or _field(node, "parameter")
        declared = yield from self.parameter_types(parameters, scope)
        returns: tuple[Type | None, ...] = ()
        result = _field(node, "return_type")
        if result is not None:
            returns = ((yield from self.annotation(result, scope)),)
        key = _key(node)
        frames = self.frames
        this = self.this if node.type == "arrow_function" else None
        current = self.current_class if node.type == "arrow_function" else None
        infer = None
        if result is None and node.type not in (
            "generator_function",
            "generator_function_declaration",
        ):

            def infer() -> Steps[Type | None]:
                return self.infer(key, node, scope, frames, declared, this, current)

        literal = self.literal_return(node, parameters)
        function = Function(returns, key, infer, literal=literal)
        if self.recording:
            self.defer(node, scope, frames, declared, this, current)
        self.frames = saved
        return function

    def literal_return(
        self, node: tree_sitter.Node, parameters: tree_sitter.Node | None
    ) -> Literal | None:
        """A single literal returned by a synchronous function without parameters."""
        body = _field(node, "body")
        if (
            node.type != "function_declaration"
            or not parameters
            or parameters.named_child_count
            or not body
            or body.named_child_count != 1
            or any(c.type == "async" for c in node.children)
        ):
            return None
        statement = body.named_children[0]
        if statement.type != "return_statement" or statement.named_child_count != 1:
            return None
        value = statement.named_children[0]
        if value.type == "string":
            text = specifier(value, self.data)
            return Literal(text) if text is not None else None
        if value.type == "number":
            number = integer_value(self.text(value))
            return Literal(number) if number is not None else None
        return None

    def parameter_types(
        self, node: tree_sitter.Node | None, scope: Scope
    ) -> Steps[dict[str, Type | None]]:
        """The types that the annotations of a parameter list give its names."""
        types: dict[str, Type | None] = {}
        if node is None or node.type == "identifier":
            return types
        for parameter in node.named_children:
            annotation = _field(parameter, "type")
            if annotation is None:
                continue
            declared = yield from self.annotation(annotation, scope)
            pattern = _field(parameter, "pattern")
            if pattern is not None and pattern.type == "identifier":
                types[self.text(pattern)] = declared
        return types

    def defer(
        self,
        node: tree_sitter.Node,
        scope: Scope,
        frames: tuple[Frame, ...],
        declared: dict[str, Type | None],
        this: Type | None,
        current: LocalType | None,
        methods: list[Callable[[], None]] | None = None,
    ) -> None:
        """Schedules the walk of a function's body (to `methods` for a class)."""

        def walk_body() -> None:
            self.complete(
                self.function_body(node, scope, frames, declared, this, current)
            )

        (self.deferred if methods is None else methods).append(walk_body)

    def function_body(
        self,
        node: tree_sitter.Node,
        parent: Scope,
        frames: tuple[Frame, ...],
        declared: dict[str, Type | None],
        this: Type | None,
        current: LocalType | None,
    ) -> Steps[bool]:
        """
        Walks a function's body, which runs after the code around it, in a
        scope that sees what the enclosing scopes ever bound. Returns
        whether every path through it ends in a `return` or `throw`.
        """
        parameters = _field(node, "parameters") or _field(node, "parameter")
        body = _field(node, "body")
        statements = (
            []
            if body is None
            else body.named_children
            if body.type == "statement_block"
            else [body]
        )
        names = function_names(parameters, statements, self.data)
        # A leaf function never exposes its locals to a deferred body.
        index = bisect.bisect_right(self.closures, node.start_byte)
        nested = index < len(self.closures) and self.closures[index] < node.end_byte
        scope = Scope(
            parent, closure=True, local_names=frozenset(names), record_history=nested
        )
        saved = (
            self.frames,
            self.function,
            self.this,
            self.current_class,
            self.breakable,
            self.loops,
            self.labels,
        )
        self.function = node.start_byte + 1
        self.frames = frames
        self.frames = (*frames, self.frame(names, None, statements))
        self.this, self.current_class = this, current
        self.breakable, self.loops, self.labels = [], [], {}
        yield from self.parameters(parameters, declared, scope)
        if body is not None and body.type != "statement_block":
            value = yield from self.evaluate(body, scope)
            if self.returns is not None:
                self.returns.append(value.type)
            ended = True
        else:
            ended = yield from self.block(statements, scope, hoisted=True)
        (
            self.frames,
            self.function,
            self.this,
            self.current_class,
            self.breakable,
            self.loops,
            self.labels,
        ) = saved
        return ended

    def parameters(
        self,
        node: tree_sitter.Node | None,
        declared: dict[str, Type | None],
        scope: Scope,
    ) -> Steps[None]:
        """Binds a function's parameters, and walks their default values."""
        if node is None:
            return
        if node.type == "identifier":
            self.bind(self.text(node), UNKNOWN, scope)
            return
        for parameter in node.named_children:
            pattern = _field(parameter, "pattern") or parameter
            default = _field(parameter, "value")
            if pattern.type == "assignment_pattern":
                default = _field(pattern, "right")
                pattern = _field(pattern, "left") or pattern
            if default is not None:
                yield from self.evaluate(default, scope)
            if pattern.type == "identifier":
                # An argument, or the default: only an annotation says more.
                annotated = declared.get(self.text(pattern))
                binding = UNKNOWN if annotated is None else Value(annotated)
                self.bind(self.text(pattern), binding, scope)
            elif pattern.type in ("object_pattern", "array_pattern", "rest_pattern"):
                yield from self.assign(pattern, NOTHING, scope)

    def infer(
        self,
        key: NodeKey,
        node: tree_sitter.Node,
        parent: Scope,
        frames: tuple[Frame, ...],
        declared: dict[str, Type | None],
        this: Type | None,
        current: LocalType | None,
    ) -> Steps[Type | None]:
        """
        The result type of a function without a result annotation: the join
        of the types its `return` statements give, walking its body without
        recording sites. A function that can end without `return`, a
        generator and a function that calls itself have none. Results are
        inferred only in function bodies, which run after the code around
        every function, and for methods once their class's fields are known,
        so that each function is inferred once.
        """
        if key in self.inferred:
            return self.inferred[key]
        owner = this if isinstance(this, LocalType) else None
        if (
            not self.final
            or (owner is not None and owner not in self.collected)
            or key in self.inferring
        ):
            return None
        saved = self.returns, self.collecting, self.recording
        self.returns, self.collecting, self.recording = [], None, False
        self.inferring.add(key)
        try:
            body = self.function_body(node, parent, frames, declared, this, current)
            ended = yield from _nested(body)
            returned = self.returns
        finally:
            self.inferring.discard(key)
            self.returns, self.collecting, self.recording = saved
        if not ended or not returned:
            result = None
        else:
            result = returned[0]
            for value in returned[1:]:
                result = join_types(result, value)
        self.inferred[key] = result
        return result

    def class_declaration(
        self, node: tree_sitter.Node, scope: Scope
    ) -> Steps[LocalType]:
        """A class declaration or expression: a type of the file."""
        name = _field(node, "name")
        local = LocalType(self.text(name) if name is not None else "")
        saved = self.type_parameters(node)
        for child in node.named_children:
            if child.type != "class_heritage":
                continue
            for clause in child.named_children:
                if clause.type == "extends_clause":
                    value = _field(clause, "value")
                    if value is not None:
                        base = yield from self.evaluate(value, scope)
                        referent = base.referent
                        if isinstance(referent, LocalType) or (
                            isinstance(referent, Symbol)
                            and self.catalog.is_type(referent)
                        ):
                            local.embedded.append(referent)
                    for arguments in clause.children_by_field_name("type_arguments"):
                        yield from self.annotations(arguments, scope)
                elif clause.type == "implements_clause":
                    for interface in clause.named_children:
                        found = yield from self.annotation(interface, scope)
                        if found is not None:
                            local.embedded.append(found)
                elif clause.type in (
                    "identifier",
                    "member_expression",
                    "call_expression",
                ):
                    # The JavaScript grammar's `extends` holds the expression.
                    base = yield from self.evaluate(clause, scope)
                    referent = base.referent
                    if isinstance(referent, LocalType) or (
                        isinstance(referent, Symbol) and self.catalog.is_type(referent)
                    ):
                        local.embedded.append(referent)
        if name is not None and node.type != "class":
            self.bind(self.text(name), local, scope)
            self.bind(TYPE + self.text(name), local, scope)
        methods: list[Callable[[], None]] = []
        body = _field(node, "body")
        members = [] if body is None else body.named_children
        frames = self.frames
        instance = local
        for member in members:
            yield from self.class_member(
                member, local, scope, frames, methods, instance
            )
        if self.recording:
            self.uncollected.append((local, methods))
            self.deferred.extend(methods)
        self.frames = saved
        return local

    def class_member(
        self,
        member: tree_sitter.Node,
        local: LocalType,
        scope: Scope,
        frames: tuple[Frame, ...],
        methods: list[Callable[[], None]],
        instance: LocalType,
    ) -> Steps[None]:
        kind = member.type
        name_node = _field(member, "name") or _field(member, "property")
        name = None
        if name_node is not None:
            if name_node.type == "computed_property_name":
                yield from self.walk(name_node, scope)
            else:
                name = self.property_name(name_node)
        if kind == "method_definition":
            saved = self.type_parameters(member)
            method_frames = self.frames
            parameters = _field(member, "parameters")
            declared = yield from self.parameter_types(parameters, scope)
            returns: tuple[Type | None, ...] = ()
            result = _field(member, "return_type")
            if result is not None:
                returns = ((yield from self.annotation(result, scope)),)
            key = _key(member)
            infer = None
            if result is None:

                def infer() -> Steps[Type | None]:
                    return self.infer(
                        key, member, scope, method_frames, declared, instance, local
                    )

            function = Function(returns, key, infer)
            accessor = self.accessor(member, local, name)
            if name == "constructor" and parameters is not None:
                yield from self.parameter_properties(parameters, local, declared)
            elif name is not None and accessor == "get":
                local.fields[name] = returns[0] if returns else None
                self.annotated_names.setdefault(local, set()).add(name)
            elif name is not None and accessor is None:
                local.methods[name] = function
            if self.recording:
                self.defer(
                    member, scope, method_frames, declared, instance, local, methods
                )
            self.frames = saved
            return
        if kind in ("public_field_definition", "field_definition"):
            annotation = _field(member, "type")
            declared_type: Type | None = None
            if annotation is not None:
                declared_type = yield from self.annotation(annotation, scope)
                if name is not None:
                    local.fields[name] = declared_type
                    self.annotated_names.setdefault(local, set()).add(name)
            value = _field(member, "value")
            if value is not None and any(c.type == "static" for c in member.children):
                # A static field is initialised where the class is defined.
                saved = self.this, self.current_class
                self.this, self.current_class = local, local
                result = yield from self.evaluate(value, Scope(scope))
                self.this, self.current_class = saved
                if name is not None and annotation is None:
                    local.fields[name] = result.type
                    self.annotated_names.setdefault(local, set()).add(name)
            elif value is not None and self.recording:
                methods.append(
                    self.initializer(value, scope, frames, instance, local, name)
                )
            elif name is not None and annotation is None:
                local.fields.setdefault(name, None)
            return
        if kind == "class_static_block":
            # Runs where the class is defined.
            saved = self.this, self.current_class
            self.this, self.current_class = local, local
            body = _field(member, "body")
            yield from _nested(self.block(_statements(body), Scope(scope)))
            self.this, self.current_class = saved
            return
        if kind in (
            "method_signature",
            "abstract_method_signature",
            "index_signature",
            "property_signature",
        ):
            yield from self.annotations(member, scope)
            return
        if kind not in ("comment", "decorator", ";"):
            yield from self.walk(member, scope)

    def parameter_properties(
        self,
        parameters: tree_sitter.Node,
        local: LocalType,
        declared: dict[str, Type | None],
    ) -> Steps[None]:
        """Constructor parameters with an accessibility (`private h: H`) are fields."""
        for parameter in parameters.named_children:
            if not any(
                child.type
                in ("accessibility_modifier", "readonly", "override_modifier")
                for child in parameter.children
            ):
                continue
            pattern = _field(parameter, "pattern")
            if pattern is not None and pattern.type == "identifier":
                name = self.text(pattern)
                local.fields[name] = declared.get(name)
                if _field(parameter, "type") is not None:
                    self.annotated_names.setdefault(local, set()).add(name)
        return
        yield

    def initializer(
        self,
        value: tree_sitter.Node,
        scope: Scope,
        frames: tuple[Frame, ...],
        this: Type | None,
        current: LocalType | None,
        name: str | None,
    ) -> Callable[[], None]:
        """The walk of a field's initialiser or a static block, which runs later."""

        def walk() -> None:
            saved = self.frames, self.this, self.current_class
            self.frames, self.this, self.current_class = frames, this, current
            inner = Scope(scope, closure=True)
            if value.type == "statement_block":
                self.complete(self.block(value.named_children, inner))
            else:
                result = self.complete(self.evaluate(value, inner))
                if self.collecting is not None and name is not None:
                    self.assigned_fields.setdefault(name, []).append(result.type)
            self.frames, self.this, self.current_class = saved

        return walk

    def collect_classes(self) -> None:
        """
        Collects the types of the fields of the classes defined since the
        last collection: a field a class annotates keeps its annotation;
        another has the join of the types that the class's methods and
        initialisers assign it.
        """
        if not self.uncollected:
            return
        uncollected, self.uncollected = self.uncollected, []
        for local, methods in uncollected:
            saved = self.collecting, self.assigned_fields, self.recording
            self.collecting, self.assigned_fields, self.recording = local, {}, False
            for method in methods:
                method()
            assigned = self.assigned_fields
            self.collecting, self.assigned_fields, self.recording = saved
            annotated = self.annotated_names.get(local, set())
            for name, types in assigned.items():
                if name in annotated:
                    continue
                joined = types[0]
                for value_type in types[1:]:
                    joined = join_types(joined, value_type)
                local.fields[name] = joined
            self.collected.add(local)

    # Expressions.

    def walk(self, node: tree_sitter.Node, scope: Scope) -> Steps[None]:
        """Walks the expressions in `node` for sites."""
        for child in node.named_children:
            if child.type in ("comment", "type_annotation", "type_arguments"):
                if child.type != "comment":
                    yield from self.annotations(child, scope)
                continue
            if child.type in _STATEMENTS:
                yield from self.statement(child, scope)
            else:
                yield from self.evaluate(child, scope)

    def evaluate(self, node: tree_sitter.Node, scope: Scope) -> Steps[Evaluated]:
        """
        Walks the expression `node`, as a task of its own unless it is a
        name or has no parts; returns what it names and its type.
        """
        kind = node.type
        if kind == "identifier":
            return self.identifier(node, scope)
        if kind == "number":
            number = integer_value(self.text(node))
            return NOTHING if number is None else Evaluated(known=Literal(number))
        if kind == "this":
            return Evaluated(None, self.this)
        if not node.named_child_count and kind not in ("object", "array"):
            if kind == "string":
                return self.string(node)
            return NOTHING
        return (yield from _nested(self.expression(node, scope)))

    def string(self, node: tree_sitter.Node) -> Evaluated:
        value = specifier(node, self.data)
        return NOTHING if value is None else Evaluated(known=Literal(value))

    def formatted(self, node: tree_sitter.Node, scope: Scope) -> Steps[Evaluated]:
        """Fold plain interpolations while still walking unsupported substitutions."""
        text = ""
        valid = True
        for part in node.named_children:
            if part.type == "string_fragment":
                chunk = self.text(part)
                valid = valid and "\\" not in chunk
                text += chunk
            elif (
                part.type == "template_substitution"
                and part.named_child_count == 1
                and not any(c.type == "=" for c in part.children)
            ):
                value = yield from self.evaluate(part.named_children[0], scope)
                if isinstance(value.known, Literal):
                    text += str(value.known.value)
                else:
                    valid = False
            elif part.type not in ("string_start", "string_end"):
                yield from self.walk(part, scope)
                valid = False
        return (
            Evaluated(known=Literal(text))
            if valid and len(text) <= MAX_LITERAL
            else NOTHING
        )

    def expression(self, node: tree_sitter.Node, scope: Scope) -> Steps[Evaluated]:
        """Walks the expression `node`; returns what it names and its type."""
        kind = node.type
        if kind in (
            "member_expression",
            "subscript_expression",
            "call_expression",
            "new_expression",
        ):
            return (yield from self.chain(node, scope))
        if kind in WRAPPERS:
            inner = _unwrap(node)
            if inner is node:
                yield from self.walk(node, scope)
                return NOTHING
            return (yield from self.evaluate(inner, scope))
        if kind == "template_string" and any(
            c.type == "template_substitution" for c in node.named_children
        ):
            return (yield from self.formatted(node, scope))
        if kind in ("string", "template_string"):
            yield from self.walk(node, scope)
            return self.string(node)
        if kind == "await_expression":
            result = NOTHING
            for child in node.named_children:
                result = yield from self.evaluate(child, scope)
            return result
        if kind in ("as_expression", "satisfies_expression", "type_assertion"):
            return (yield from self.assertion(node, scope))
        if kind == "binary_expression":
            return (yield from self.binary(node, scope))
        if kind == "ternary_expression":
            return (yield from self.ternary(node, scope))
        if kind == "unary_expression":
            argument = _field(node, "argument")
            if argument is None:
                return NOTHING
            if _operator(node) == "delete" and _unwrap(argument).type in (
                "member_expression",
                "subscript_expression",
            ):
                yield from self.assign_member(_unwrap(argument), NOTHING, scope)
                return NOTHING
            value = yield from self.evaluate(argument, scope)
            if _operator(node) == "-" and isinstance(value.known, Literal):
                number = value.known.value
                if isinstance(number, int) and argument.type == "number":
                    return Evaluated(known=Literal(-number))
            return NOTHING
        if kind == "assignment_expression":
            return (yield from self.assignment(node, scope))
        if kind == "augmented_assignment_expression":
            return (yield from self.augmented_assignment(node, scope))
        if kind == "update_expression":
            argument = _field(node, "argument")
            if argument is not None and _unwrap(argument).type == "identifier":
                self.bind(self.text(_unwrap(argument)), UNKNOWN, scope)
            elif argument is not None:
                yield from self.assign(argument, NOTHING, scope)
            return NOTHING
        if kind == "sequence_expression":
            result = NOTHING
            for child in node.named_children:
                result = yield from self.evaluate(child, scope)
            return result
        if kind in FUNCTIONS:
            function = yield from self.define_function(node, scope)
            return Evaluated(function)
        if kind == "class":
            local = yield from self.class_declaration(node, scope)
            return Evaluated(local)
        if kind == "object":
            return Evaluated(known=(yield from self.object(node, scope)))
        if kind == "array":
            return Evaluated(known=(yield from self.array(node, scope)))
        if kind in ("jsx_opening_element", "jsx_self_closing_element"):
            for child in node.named_children:
                if child is not _field(node, "name"):
                    yield from self.evaluate(child, scope)
            return NOTHING
        if kind == "jsx_closing_element":
            return NOTHING
        if kind == "jsx_attribute":
            for child in node.named_children[1:]:
                yield from self.evaluate(child, scope)
            return NOTHING
        if kind == "instantiation_expression":
            # `f<T>`: the function, with type arguments.
            result = NOTHING
            for child in node.named_children:
                if child.type == "type_arguments":
                    yield from self.annotations(child, scope)
                else:
                    result = yield from self.evaluate(child, scope)
            return result
        yield from self.walk(node, scope)
        return NOTHING

    def object(
        self, node: tree_sitter.Node, scope: Scope, owner: Symbol | None = None
    ) -> Steps[ObjectValue | None]:
        """
        Walks an object literal, its keys, values and methods; returns its
        value (see `ObjectValue`), None if it is too large or nested too deep.
        An object literal of the catalog type `owner` sets its fields: each
        key that names a field the catalogs list is a site, which carries
        the key's value unless a later spread or key may replace it.
        """
        keys: list[tuple[str, tree_sitter.Node, Evaluated]] = []
        # Explicit keys keep their source locations. Spreads add no key sites.
        copied: dict[str, Argument | None] = {}
        replaced = 0
        children = [c for c in node.named_children if c.type != "comment"]
        self.depth += 1
        for child in children:
            if child.type in ("pair", "shorthand_property_identifier"):
                key, name, value, field = yield from self.pending_aliases(
                    child, scope, copied, self.object_pair(child, scope, owner)
                )
                if name is not None and key is not None:
                    keys.append((name, key, field))
                    copied[name] = value
                else:
                    self.change_object(scope, value)
                    self.copy_into(copied, None)
                    replaced = len(keys)
            elif child.type == "method_definition":
                yield from self.define_function(child, scope)
                key = _field(child, "name")
                name = self.property_name(key) if key else None
                self.accessor(child, node.start_byte, name)
                if name is None:
                    self.copy_into(copied, None)
                else:
                    copied.pop(name, None)
            elif child.type == "spread_element":
                source = yield from self.pending_aliases(
                    child, scope, copied, self.spread_value(child, scope)
                )
                if (
                    len(children) == 1
                    and self.depth <= MAX_DEPTH
                    and isinstance(source, ArrayValue)
                ):
                    self.depth -= 1
                    return self.copy_indices(source, node.start_byte, scope)
                self.copy_into(copied, source)
                replaced = len(keys)
            else:
                yield from self.evaluate(child, scope)
        self.depth -= 1
        return self.finish_object(
            node.start_byte, scope, copied, keys, size=len(children), replaced=replaced
        )

    def finish_object(
        self,
        origin: int,
        scope: Scope,
        copied: dict[str, Argument | None],
        keys: list[tuple[str, tree_sitter.Node, Evaluated]],
        *,
        size: int,
        replaced: int,
    ) -> ObjectValue | None:
        """Record the values that survive later properties and spreads."""
        last = {name: index for index, (name, *_) in enumerate(keys)}
        given: list[_ObjectKey] = []
        for index, (name, key, site) in enumerate(keys):
            known = (
                copied.get(name) if index >= replaced and last[name] == index else None
            )
            self.carry(site, known)
            given.append((name, key, known))
        result = None
        if size <= MAX_PROPERTIES and self.depth < MAX_DEPTH:
            result = self.snapshot(copied, given, frozenset({origin}))
        if result is None:
            for item in copied.values():
                self.change_object(scope, item)
            return None
        if len(keys) == size:
            self.complete_literals.add(id(result))
        scope.bind(f"#frozen@{origin}", Value(None, Literal(0)))
        return result

    def object_pair(
        self, node: tree_sitter.Node, scope: Scope, owner: Symbol | None
    ) -> Steps[tuple[tree_sitter.Node | None, str | None, Argument | None, Evaluated]]:
        if node.type == "shorthand_property_identifier":
            name = self.property_name(node)
            if name is None:
                return node, None, None, NOTHING
            field = self.typed_key(owner, name, node) if owner is not None else NOTHING
            return node, name, self.identifier(node, scope).known, field
        key = _field(node, "key")
        name = None
        if key is not None and key.type == "computed_property_name":
            yield from self.walk(key, scope)
        elif key is not None:
            name = self.property_name(key)
        field = NOTHING
        if owner is not None and name is not None and key is not None:
            field = self.typed_key(owner, name, key)
        value = NOTHING
        if (inner := _field(node, "value")) is not None:
            value = yield from self.evaluate_as(inner, scope, field.type)
        return key, name, value.known, field

    def copy_into(
        self, properties: dict[str, Argument | None], source: Argument | None
    ) -> None:
        """A missing tracked key may still override a default."""
        copied = (
            self.copied_properties(source, properties)
            if isinstance(source, Container)
            else {}
        )
        explicit = (
            _properties(source)
            if isinstance(source, ObjectValue) and id(source) in self.complete_literals
            else None
        )
        for name, old in list(properties.items()):
            if explicit is not None and name not in explicit:
                continue
            if (
                name in copied
                and isinstance(source, Container)
                and self.definite_key(source, name, copied[name])
            ):
                continue
            if isinstance(old, Container):
                copied[name] = self.merge_objects(old, copied.get(name))
            else:
                del properties[name]
        properties.update(copied)

    def definite_key(
        self, source: Container, name: str, value: Argument | None
    ) -> bool:
        """A missing array entry leaves an earlier object property intact."""
        if isinstance(value, Container) and -1 in self.origins[id(value)]:
            return False
        if isinstance(source, ArrayValue):
            index = _index(name)
            return (
                index is not None
                and index < min(self.lengths[id(source)])
                and index not in self.nullish_slots[id(source)]
                and not self.uncertain_index(source, name)
            )
        return value is not None

    def literal_fields(self, owner: Symbol, value: Argument | None) -> None:
        """
        The object literal whose value is `value` sets fields of the catalog
        type `owner`, where it is used: its keys that name fields are sites,
        as if the literal were written there.
        """
        if not self.recording or not isinstance(value, ObjectValue):
            return
        literal = self.literals.get(id(value))
        if literal is None or literal[0] is not value:
            return
        for name, key, known in literal[1]:
            field = self.typed_key(owner, name, key)
            self.carry(field, known)
            # A typed literal may already have a site from its declaration.
            # Only a matching parameter establishes use of that field by a call.
            index = self.typed_keys.get(_key(key))
            if (
                index is not None
                and isinstance(field.referent, Symbol)
                and self.catalog.same_symbol(self.sites[index].target, field.referent)
            ):
                self.sites[index] = dataclasses.replace(
                    self.sites[index], syntax=Syntax.ARGUMENT
                )
            if isinstance(field.type, Symbol):
                self.literal_fields(field.type, known)

    def typed_key(self, owner: Symbol, name: str, key: tree_sitter.Node) -> Evaluated:
        """The field `name` of the catalog type `owner` that an object key sets."""
        found = find_member(self.catalog, owner, name, SEPARATOR)
        if found is None:
            return NOTHING
        if _key(key) in self.typed_keys:
            return Evaluated(found, self.catalog.field_type(found))
        field = self.named(found, key)
        if isinstance(field.known, SiteValue):
            self.typed_keys[_key(key)] = field.known.site
        return field

    def array(self, node: tree_sitter.Node, scope: Scope) -> Steps[ArrayValue | None]:
        """Retain the possible offsets after each spread, including shorter paths."""
        elements = list(_elements(node))
        if len(elements) == 1 and elements[0] and elements[0].type == "spread_element":
            return (yield from self.array_copy(node, elements[0], scope))
        items: dict[str, Argument | None] = {}
        offsets = {0}
        holes: set[int] = set()
        self.depth += 1
        for child in elements:
            spread = None
            value = None
            if child is None or child.type == "null":
                if len(offsets) == 1:
                    holes.update(offsets)
            elif child.type == "spread_element":
                spread = yield from self.pending_aliases(
                    child, scope, items, self.spread(child, scope)
                )
                self.spread_positions(node.start_byte, spread, offsets, holes)
            else:
                element = yield from self.pending_aliases(
                    child, scope, items, self.evaluate(child, scope)
                )
                value = element.known
            values = spread.items if spread else (value,)
            lengths = self.lengths[id(spread)] if spread else (1,)
            for offset in offsets:
                self.append_items(items, offset, values)
            offsets = {
                min(MAX_ITEMS + 1, start + n) for start in offsets for n in lengths
            }
        self.depth -= 1
        result = self.finish_array(node.start_byte, scope, items, offsets, holes)
        if result is not None:
            self.record_defaults(result, elements)
        return result

    def record_defaults(
        self, array: ArrayValue, elements: list[tree_sitter.Node | None]
    ) -> None:
        """Keep literal distinctions that ArrayValue represents as None."""
        defaults = {}
        for i, element in enumerate(elements):
            if element is None:
                defaults[i] = True
                continue
            kind = _unwrap(element).type
            if kind == "spread_element":
                break
            if kind in ("null", "true", "false"):
                defaults[i] = False
            elif kind == "undefined" and self.frame_of("undefined") is None:
                defaults[i] = True
        if defaults:
            self.array_defaults[id(array)] = defaults

    def array_copy(
        self, node: tree_sitter.Node, spread: tree_sitter.Node, scope: Scope
    ) -> Steps[ArrayValue | None]:
        """A shallow copy keeps the offsets and overwrites of its source."""
        origin = node.start_byte
        self.depth += 1
        source = yield from self.spread_value(spread, scope)
        self.depth -= 1
        if not isinstance(source, ArrayValue):
            self.change_object(scope, source)
            self.spreads[origin] = (0, 1)
            return self.finish_array(origin, scope, {}, {1}, set())
        origins = self.origins[id(source)]
        if len(origins) == 1 and (previous := next(iter(origins))) in self.spreads:
            self.spreads[origin] = self.spreads[previous]
        elif -1 in origins or not origins.isdisjoint(self.spreads):
            self.spreads[origin] = (0, None)
        scope.bind(f"#frozen@{origin}", Value(None, Literal(0)))
        return self.array_snapshot(
            _properties(source),
            frozenset({origin}),
            self.lengths[id(source)],
            self.nullish_slots[id(source)],
            writes=self.overwrites.get(id(source)),
        )

    def spread_positions(
        self, origin: int, spread: ArrayValue | None, offsets: set[int], holes: set[int]
    ) -> None:
        if spread is not None and len(offsets) == 1:
            holes.update(min(offsets) + i for i in self.nullish_slots[id(spread)])
        if spread is not None and -1 not in self.origins[id(spread)]:
            return
        start = min(offsets)
        suffix = start + (min(self.lengths[id(spread)]) if spread else 1)
        if origin in self.spreads:
            # Several unknown spreads may shift every item after the first.
            start = self.spreads[origin][0]
            suffix = None
        self.spreads[origin] = (start, suffix)

    def finish_array(
        self,
        origin: int,
        scope: Scope,
        items: dict[str, Argument | None],
        offsets: set[int],
        holes: set[int],
    ) -> ArrayValue | None:
        """Positions beyond the shortest length may be absent."""
        if max(offsets) > MAX_ITEMS or self.depth >= MAX_DEPTH:
            for item in items.values():
                self.change_object(scope, item)
            return None
        scope.bind(f"#frozen@{origin}", Value(None, Literal(0)))
        for i in range(min(offsets), max(offsets)):
            item = items.get(str(i))
            items[str(i)] = (
                self.merge_objects(item, None) if isinstance(item, Container) else None
            )
        return self.array_snapshot(
            items, frozenset({origin}), frozenset(offsets), frozenset(holes)
        )

    def append_items(
        self,
        items: dict[str, Argument | None],
        offset: int,
        values: tuple[Argument | None, ...],
    ) -> None:
        for index, value in enumerate(values, offset):
            name = str(index)
            if name in items:
                old = items[name]
                if old is value:
                    continue
                if isinstance(old, Container) or isinstance(value, Container):
                    value = self.merge_objects(old, value)
                elif old != value:
                    value = None
            items[name] = value

    def spread_value(
        self, node: tree_sitter.Node, scope: Scope
    ) -> Steps[Argument | None]:
        value = NOTHING
        for child in node.named_children:
            if child.type != "comment":
                value = yield from self.evaluate(child, scope)
        return value.known

    def spread(self, node: tree_sitter.Node, scope: Scope) -> Steps[ArrayValue | None]:
        array = yield from self.spread_value(node, scope)
        if isinstance(array, ArrayValue) and self.origins[id(array)].isdisjoint(
            self.spreads
        ):
            return array
        self.change_object(scope, array)
        return None

    def possible_element(self, array: ArrayValue, name: str | None) -> Evaluated:
        """A read does not mutate any candidate, but a later write could."""
        index = _index(name) if name else None
        items = array.items
        origins = self.origins[id(array)]
        if index is None:
            items += tuple(self.overwrites.get(id(array), {}).values())
        if index is not None and len(origins) == 1:
            origin = next(iter(origins))
            if origin in self.spreads:
                start, suffix = self.spreads[origin]
                # The spread can be empty or arbitrarily long. Include the
                # known alternative and every suffix item that can shift here.
                if suffix is not None:
                    items = (
                        items[index : index + 1]
                        + items[suffix : suffix + index - start + 1]
                    )
        return Evaluated(known=self.possible_alias(items))

    def possible_alias(self, items: tuple[Argument | None, ...]) -> Container | None:
        """A write through an unknown property can reach any of its candidates."""
        possible = None
        for item in items:
            if isinstance(item, Container):
                possible = self.merge_objects(possible, item)
        return possible

    def uncertain_index(self, owner: Argument | None, name: str | None) -> bool:
        if not isinstance(owner, ArrayValue):
            return False
        index = _index(name) if name is not None else None
        if index is None:
            return True
        return name not in self.overwrites.get(id(owner), {}) and self.shifted(
            owner, index
        )

    def shifted(self, owner: ArrayValue, index: int) -> bool:
        return any(
            origin in self.spreads and index >= self.spreads[origin][0]
            for origin in self.origins[id(owner)]
        )

    def property_value(self, owner: Container, name: str) -> Argument | None:
        if isinstance(owner, ArrayValue):
            writes = self.overwrites.get(id(owner), {})
            if name in writes:
                return writes[name]
            if name.isdecimal() and self.uncertain_index(owner, name):
                return self.possible_element(owner, name).known
        properties = _properties(owner)
        if name not in properties and name.isdecimal() and _index(name) is None:
            # A copied suffix can also reach indices outside the tracked range.
            return self.possible_alias(tuple(properties.values()))
        return properties.get(name)

    def assertion(self, node: tree_sitter.Node, scope: Scope) -> Steps[Evaluated]:
        """
        `e as T`, `<T>e` and `e satisfies T`: a value of type T. An object
        literal `e` has the type's fields.
        """
        value = NOTHING
        asserted: Type | None = None
        constant = False
        operands: list[tree_sitter.Node] = []
        for child in node.named_children:
            if child.type in _TYPES:
                asserted = yield from self.annotation(child, scope)
            elif child.type == "type_arguments":
                for argument in child.named_children:
                    asserted = yield from self.annotation(argument, scope)
            elif child.type == "const":
                constant = True
            elif child.type != "comment":
                operands.append(child)
        for operand in operands:
            value = yield from self.evaluate_as(operand, scope, asserted)
        if constant or (node.type == "satisfies_expression" and asserted is None):
            return value
        return Evaluated(None, asserted, value.known)

    def evaluate_as(
        self, node: tree_sitter.Node, scope: Scope, expected: Type | None
    ) -> Steps[Evaluated]:
        """
        Walks the expression `node`, whose value has the type `expected`: an
        object literal of a catalog type has its fields, which are sites.
        """
        inner = _unwrap(node)
        if inner.type == "object" and isinstance(expected, Symbol):
            return Evaluated(known=(yield from self.object(inner, scope, expected)))
        return (yield from self.evaluate(node, scope))

    def binary(self, node: tree_sitter.Node, scope: Scope) -> Steps[Evaluated]:
        """
        A chain of binary operators. Generated code chains thousands of
        operands, so the left operands are walked in a loop. `a || b` and
        `a ?? b` have one of their operands' values; `+` joins known strings.
        """
        operands: list[tree_sitter.Node] = []
        operations = []
        operators: set[str] = set()
        left: tree_sitter.Node | None = node
        while left is not None and left.type == "binary_expression":
            operators.add(_operator(left))
            operations.append(_operator(left))
            if (right := _field(left, "right")) is not None:
                operands.append(right)
            left = _field(left, "left")
        if left is not None:
            operands.append(left)
        operands.reverse()
        logical = operators <= {"||", "??", "&&"}
        values: list[Evaluated] = []
        current = scope
        for index, operand in enumerate(operands):
            if logical and index > 0 and current is scope and self.assigns(operand):
                # Later operands run only on some paths.
                current = scope.fork()
            values.append((yield from self.evaluate(operand, current)))
        if current is not scope:
            scope.join([scope.fork(), current])
        if operators <= {"||", "??"}:
            joined = values[0].type
            for value in values[1:]:
                joined = join_types(joined, value.type)
            return Evaluated(None, joined)
        if len(operations) + 1 == len(values):
            result = values[0].known
            for op, operand in zip(reversed(operations), values[1:], strict=True):
                result = _binary(result, op, operand.known)
            return Evaluated(known=result)
        return NOTHING

    def assigns(self, node: tree_sitter.Node) -> bool:
        """Whether code in `node` may bind names."""
        index = bisect.bisect_left(self.assignments, node.start_byte)
        return index < len(self.assignments) and self.assignments[index] < node.end_byte

    def ternary(self, node: tree_sitter.Node, scope: Scope) -> Steps[Evaluated]:
        if (condition := _field(node, "condition")) is not None:
            yield from self.evaluate(condition, scope)
        values = []
        branches: list[Scope] = []
        for name in ("consequence", "alternative"):
            branch = _field(node, name)
            if branch is None:
                continue
            path = scope.fork() if self.assigns(branch) else scope
            values.append((yield from self.evaluate(branch, path)))
            if path is not scope:
                branches.append(path)
        if branches:
            scope.join(branches + ([scope.fork()] if len(branches) < 2 else []))
        if len(values) != 2:
            return NOTHING
        a, b = values
        result = self.merge(Value(a.type, a.known), Value(b.type, b.known))
        return (
            Evaluated(None, result.type, result.known)
            if isinstance(result, Value)
            else NOTHING
        )

    def assignment(self, node: tree_sitter.Node, scope: Scope) -> Steps[Evaluated]:
        left = _field(node, "left")
        right = _field(node, "right")
        if left is not None and _unwrap(left).type in (
            "member_expression",
            "subscript_expression",
        ):
            return (
                yield from self.assign_member(
                    _unwrap(left), NOTHING, scope, right=right
                )
            )
        value = NOTHING
        if right is not None:
            value = yield from self.evaluate(right, scope)
        if left is not None:
            yield from self.assign(left, value, scope, right)
        return value

    def right_operand(
        self, right: tree_sitter.Node, scope: Scope, operator: str
    ) -> Steps[Evaluated]:
        if operator not in ("||=", "&&=", "??="):
            return (yield from self.evaluate(right, scope))
        path = scope.fork()
        value = yield from self.evaluate(right, path)
        scope.join([scope, path])
        return value

    def augmented_assignment(
        self, node: tree_sitter.Node, scope: Scope
    ) -> Steps[Evaluated]:
        left = _field(node, "left")
        right = _field(node, "right")
        operator = _operator(node)
        logical = operator in ("||=", "&&=", "??=")
        target = None if left is None else _unwrap(left)
        if target is None:
            return NOTHING
        if target.type in ("member_expression", "subscript_expression"):
            return (
                yield from self.assign_member(
                    target, NOTHING, scope, right=right, operator=operator
                )
            )
        old = NOTHING
        if target.type == "identifier" and logical:
            old = self.identifier(target, scope)
            _, binding = self.lookup(self.text(target), scope)
        else:
            binding = None
        value = NOTHING
        if right is not None:
            value = yield from self.right_operand(right, scope, operator)
        if target.type == "identifier":
            name = self.text(target)
            if logical and (binding is None or binding is NULLISH_VALUE):
                # The name held nothing a library value could be.
                self.bind(name, self.binding(value), scope)
            elif logical:
                joined = Evaluated(None, join_types(old.type, value.type))
                self.bind(name, self.binding(joined), scope)
            else:
                self.bind(name, UNKNOWN, scope)
            return NOTHING
        yield from self.walk(target, scope)
        return NOTHING

    def identifier(self, node: tree_sitter.Node, scope: Scope) -> Evaluated:
        name = self.text(node)
        declared, binding = self.lookup(name, scope)
        if not declared:
            if name in GLOBAL_OBJECTS:
                return Evaluated(Module(frozenset({GLOBAL})))
            symbol = Symbol(name, frozenset({GLOBAL}))
            if self.catalog.declares(symbol) or self.catalog.field_type(symbol):
                return self.named(symbol, node)
            return NOTHING
        if isinstance(binding, Symbol):
            return self.named(binding, node)
        if isinstance(binding, Value):
            return Evaluated(None, binding.type, known=binding.known)
        if isinstance(binding, (Module, LocalType, LocalFunction)):
            return Evaluated(binding)
        return NOTHING

    def chain(self, node: tree_sitter.Node, scope: Scope) -> Steps[Evaluated]:
        """
        Walks a call, member or construction and the ones it is applied to,
        as in `a.b().c.d()`. Generated code chains them deeper than
        recursion allows, so the chain is walked in a loop, innermost first.
        """
        links: list[tree_sitter.Node] = []
        inner: tree_sitter.Node | None = node
        while inner is not None:
            if inner.type in ("member_expression", "subscript_expression"):
                links.append(inner)
                inner = _field(inner, "object")
            elif inner.type == "call_expression":
                links.append(inner)
                inner = _field(inner, "function")
            elif inner.type == "new_expression":
                links.append(inner)
                inner = _field(inner, "constructor")
            elif inner.type == "non_null_expression" and inner.named_children:
                inner = inner.named_children[0]
            else:
                break
        result = NOTHING
        if inner is not None:
            if inner.type == "import":
                result = NOTHING
            elif inner.type == "super":
                result = self.super_value()
            else:
                result = yield from self.evaluate(inner, scope)
        for index in reversed(range(len(links))):
            link = links[index]
            if link.type == "call_expression":
                result = yield from self.call(link, result, scope)
            elif link.type == "new_expression":
                result = yield from self.construction(link, result, scope)
            else:
                name = yield from self.member_name(link, scope)
                if index and links[index - 1].type == "call_expression":
                    self.change_object(scope, result.known)
                result = self.read_member(result, name, link, scope)
        return result

    def read_member(
        self, owner: Evaluated, name: str | None, link: tree_sitter.Node, scope: Scope
    ) -> Evaluated:
        if isinstance(owner.known, ArrayValue):
            if name is None or (
                name.isdecimal() and self.uncertain_index(owner.known, name)
            ):
                return self.possible_element(owner.known, name)
        if name is None:
            self.change_object(scope, owner.known)
            return NOTHING
        if self.leads(owner, self.catalog_member(owner, name)):
            owner = dataclasses.replace(owner, known=None)
        return self.member(owner, name, link)

    def super_value(self) -> Evaluated:
        """`super`: the members of the bases of the class whose method runs."""
        owner = self.current_class
        if owner is None:
            return NOTHING
        return Evaluated(None, LocalType("super", embedded=list(owner.embedded)))

    def member(self, owner: Evaluated, name: str, node: tree_sitter.Node) -> Evaluated:
        """The member `name` of `owner`, which `node` names."""
        referent = owner.referent
        if isinstance(referent, Module):
            symbols = [
                Symbol(name, frozenset({path})) for path in sorted(referent.paths)
            ]
            symbol = Symbol(name, referent.paths)
            if any(
                self.catalog.declares(s) or self.catalog.field_type(s) for s in symbols
            ):
                return self.named(symbol, node)
            return NOTHING
        if isinstance(referent, Symbol) and self.catalog.is_type(referent):
            # A static member, or an enum member; or a member of the value of
            # the same name (a namespace and a constant may share one).
            found = find_member(self.catalog, referent, name, SEPARATOR)
            if found is not None:
                return self.named(found, node)
            if not isinstance(owner.type, Symbol):
                return NOTHING
        if isinstance(referent, LocalType):
            return self.local_member(referent, name, node)
        if isinstance(owner.type, Symbol):
            found = find_member(self.catalog, owner.type, name, SEPARATOR)
            return NOTHING if found is None else self.named(found, node, owner)
        if isinstance(owner.type, LocalType):
            return self.local_member(owner.type, name, node)
        if isinstance(owner.known, Container):
            child = self.property_value(owner.known, name)
            if isinstance(child, Container):
                return Evaluated(known=child)
        return NOTHING

    def local_member(
        self, owner: LocalType, name: str, node: tree_sitter.Node
    ) -> Evaluated:
        """
        The member `name` of a class of the file: its own methods and fields,
        then those of its bases, breadth-first.
        """
        queue: list[Type] = [owner]
        seen: set[LocalType] = set()
        while queue:
            current = queue.pop(0)
            if isinstance(current, Symbol):
                found = find_member(self.catalog, current, name, SEPARATOR)
                if found is not None:
                    return self.named(found, node)
            elif current not in seen:
                seen.add(current)
                if name in current.methods:
                    return Evaluated(current.methods[name])
                if name in current.fields:
                    return Evaluated(None, current.fields[name])
                queue.extend(current.embedded)
        return NOTHING

    def call(
        self, node: tree_sitter.Node, callee: Evaluated, scope: Scope
    ) -> Steps[Evaluated]:
        """A call of `callee`, which is walked already."""
        function = _field(node, "function")
        arguments = _field(node, "arguments")
        for type_arguments in node.children_by_field_name("type_arguments"):
            yield from self.annotations(type_arguments, scope)
        if function is not None:
            if arguments is not None and self.builtin_freeze(function):
                args = [c for c in arguments.named_children if c.type != "comment"]
                if len(args) == 1 and args[0].type != "spread_element":
                    result = yield from self.evaluate(args[0], scope)
                    self.freeze(scope, result.known)
                    return result
            loaded = self.loaded(function, arguments, scope)
            if loaded is not None:
                if arguments is not None:
                    yield from self.walk(arguments, scope)
                return loaded
        known: list[Argument | None] = []
        if arguments is not None:
            known = yield from self.arguments(arguments, callee, scope)
        return (yield from self.call_result(callee, arguments, known))

    def call_result(
        self,
        callee: Evaluated,
        arguments: tree_sitter.Node | None,
        known: list[Argument | None],
    ) -> Steps[Evaluated]:
        referent = callee.referent
        if isinstance(referent, Symbol):
            # A call's value is the callee's site.
            site = callee.known if isinstance(callee.known, SiteValue) else None
            construction = self.catalog.is_type(referent)
            if site is not None:
                self.sites[site.site] = dataclasses.replace(
                    self.sites[site.site],
                    arguments=tuple(known),
                    syntax=Syntax.CALL,
                    construction=construction,
                )
            if construction:
                return Evaluated(known=site)
            results = self.catalog.returns(referent, self.hints(known))
            if len(results) == 1:
                return Evaluated(None, results[0], known=site)
            return Evaluated(known=site)
        if isinstance(referent, LocalFunction):
            literal = (
                referent.literal
                if arguments and not arguments.named_child_count
                else None
            )
            if isinstance(referent, Function) and referent.infer is not None:
                result = yield from _nested(referent.infer())
            else:
                result = referent.returns[0] if len(referent.returns) == 1 else None
            return Evaluated(None, result, known=literal)
        return NOTHING

    def builtin_freeze(self, function: tree_sitter.Node) -> bool:
        """Only the global Object has the built-in freeze semantics."""
        owner = _field(function, "object")
        method = _field(function, "property")
        return (
            function.type == "member_expression"
            and owner is not None
            and owner.type == "identifier"
            and self.text(owner) == "Object"
            and self.frame_of("Object") is None
            and method is not None
            and self.text(method) == "freeze"
        )

    def loaded(
        self,
        function: tree_sitter.Node,
        arguments: tree_sitter.Node | None,
        scope: Scope,
    ) -> Evaluated | None:
        """
        The module that `require("m")` or `import("m")` loads, if `function`
        is one of these and `m` is written as a literal; None otherwise.
        """
        if function.type == "identifier" and self.text(function) == "require":
            if self.lookup("require", scope)[0]:
                return None
        elif function.type != "import":
            return None
        values = [] if arguments is None else arguments.named_children
        path = specifier(values[0], self.data) if len(values) == 1 else None
        binding = self.module(path)
        return Evaluated(binding) if isinstance(binding, Module) else NOTHING

    def construction(
        self, node: tree_sitter.Node, constructor: Evaluated, scope: Scope
    ) -> Steps[Evaluated]:
        """`new T(...)`, with `T` walked already."""
        for type_arguments in node.children_by_field_name("type_arguments"):
            yield from self.annotations(type_arguments, scope)
        arguments = _field(node, "arguments")
        known: list[Argument | None] = []
        if arguments is not None:
            known = yield from self.arguments(arguments, constructor, scope)
        referent = constructor.referent
        if isinstance(referent, Symbol) and self.catalog.is_type(referent):
            site = (
                constructor.known if isinstance(constructor.known, SiteValue) else None
            )
            if site is not None:
                self.sites[site.site] = dataclasses.replace(
                    self.sites[site.site],
                    arguments=tuple(known),
                    construction=True,
                    syntax=Syntax.CALL,
                )
            return Evaluated(None, referent, known=site)
        if isinstance(referent, LocalType):
            return Evaluated(None, referent)
        return NOTHING

    def arguments(
        self, node: tree_sitter.Node, callee: Evaluated, scope: Scope
    ) -> Steps[list[Argument | None]]:
        """
        Walks a call's arguments and returns their known values by position,
        without trailing unknowns; arguments after a spread (`...a`) are
        unknown.
        """
        if node.type != "arguments":
            # A tagged template.
            yield from self.evaluate(node, scope)
            return []
        values: list[Argument | None] = []
        spread = False
        referent = callee.referent
        for child in node.named_children:
            if child.type == "comment":
                continue
            if child.type == "spread_element":
                known = yield from self.spread(child, scope)
                spread = True
            else:
                expected = None
                if isinstance(referent, Symbol) and not spread:
                    expected = self.catalog.parameter_type(referent, len(values) + 1)
                value = yield from self.evaluate_as(child, scope, expected)
                known = value.known
                if isinstance(expected, Symbol):
                    self.literal_fields(expected, known)
                values.append(None if spread else known)
            if not isinstance(referent, Symbol):
                self.change_object(scope, known)
        return _trim_arguments(values)

    # Annotations.

    def annotations(self, node: tree_sitter.Node, scope: Scope) -> Steps[None]:
        """Walks type annotations in `node` for the catalog types they name."""
        yield from self.annotation(node, scope)

    def annotation(self, node: tree_sitter.Node, scope: Scope) -> Steps[Type | None]:
        """
        Walks a type annotation, recording the catalog types it names, and
        returns the type it gives a value: a catalog type or a class of the
        file, also inside `T | undefined`, `Promise<T>` and the like, or the
        one catalog type of an intersection. Other unions, intersections and
        generic types give no type.
        """
        return (yield from _nested(self.annotated(node, scope)))

    def annotated(self, node: tree_sitter.Node, scope: Scope) -> Steps[Type | None]:
        while node.type in (
            "type_annotation",
            "parenthesized_type",
            "asserts_annotation",
        ):
            children = [c for c in node.named_children if c.type != "comment"]
            if len(children) != 1:
                break
            node = children[0]
        kind = node.type
        if kind == "type_identifier":
            return self.type_name(node, scope)
        if kind == "nested_type_identifier":
            return self.nested_type(node, scope)
        if kind == "generic_type":
            name = _field(node, "name")
            arguments = _field(node, "type_arguments")
            found = None
            transparent = False
            if name is not None and name.type == "type_identifier":
                text = self.text(name)
                declared = self.frame_of(TYPE + text) or self.frame_of(text)
                transparent = declared is None and text in TRANSPARENT
                if not transparent:
                    found = self.type_name(name, scope)
            elif name is not None:
                found = yield from self.annotation(name, scope)
            types: list[Type | None] = []
            for argument in [] if arguments is None else arguments.named_children:
                types.append((yield from self.annotation(argument, scope)))
            if transparent:
                return types[0] if types else None
            return found
        if kind == "union_type":
            members: list[tree_sitter.Node] = []
            pending = [node]
            while pending:
                current = pending.pop()
                if current.type == "union_type":
                    pending.extend(reversed(current.named_children))
                else:
                    members.append(current)
            types = []
            for member in members:
                if self.nullish(member):
                    continue
                types.append((yield from self.annotation(member, scope)))
            return types[0] if len(types) == 1 else None
        if kind == "intersection_type":
            # A value of `A & B` is an A: with one catalog type among the
            # members, its fields and methods are those of the value.
            members = []
            pending = [node]
            while pending:
                current = pending.pop()
                if current.type == "intersection_type":
                    pending.extend(reversed(current.named_children))
                elif current.type != "comment":
                    members.append(current)
            listed: list[Symbol] = []
            for member in members:
                found = yield from self.annotation(member, scope)
                if isinstance(found, Symbol) and self.catalog.is_type(found):
                    listed.append(found)
            return listed[0] if len(listed) == 1 else None
        if kind in ("predefined_type", "literal_type", "this_type", "comment"):
            if kind == "this_type":
                return self.this
            return None
        if kind == "type_query":
            return None
        # Function types and method signatures may declare type parameters.
        saved = self.type_parameters(node)
        for child in node.named_children:
            if child.type in ("identifier", "property_identifier", "type_parameter"):
                if child.type == "type_parameter":
                    yield from self.annotations(child, scope)
                continue
            if child.type in _STATEMENTS or child.type == "statement_block":
                continue
            yield from self.annotation(child, scope)
        self.frames = saved
        return None

    def nullish(self, node: tree_sitter.Node) -> bool:
        """Whether a type is `null`, `undefined` or `void`."""
        text = self.text(node).strip()
        return node.type in ("predefined_type", "literal_type") and text in NULLISH

    def type_name(self, node: tree_sitter.Node, scope: Scope) -> Type | None:
        """A type named by its simple name: of the file, imported, or global."""
        name = self.text(node)
        for key in (TYPE + name, name):
            declared, binding = self.lookup(key, scope)
            if not declared:
                continue
            if isinstance(binding, LocalType):
                return binding
            if isinstance(binding, Symbol) and self.catalog.is_type(binding):
                self.record(binding, node)
                return binding
            return None
        symbol = Symbol(name, frozenset({GLOBAL}))
        if self.catalog.is_type(symbol):
            self.record(symbol, node)
            return symbol
        return None

    def nested_type(self, node: tree_sitter.Node, scope: Scope) -> Type | None:
        """`ns.Type`, with `ns` a module or a type with nested types."""
        parts = self.text(node).replace(" ", "").split(".")
        declared, binding = self.lookup(parts[0], scope)
        owner: Binding | None = binding
        if not declared and parts[0] in GLOBAL_OBJECTS:
            owner = Module(frozenset({GLOBAL}))
        for part in parts[1:]:
            if isinstance(owner, Module):
                owner = Symbol(part, owner.paths)
            elif isinstance(owner, Symbol):
                owner = find_member(self.catalog, owner, part, SEPARATOR)
            else:
                return None
        if isinstance(owner, Symbol) and self.catalog.is_type(owner):
            self.record(owner, node)
            return owner
        return None


def _fields_named(node: tree_sitter.Node, name: str) -> list[tree_sitter.Node]:
    return node.children_by_field_name(name)


def _all(root: tree_sitter.Node) -> list[tree_sitter.Node]:
    found: list[tree_sitter.Node] = []
    pending = [root]
    while pending:
        node = pending.pop()
        found.append(node)
        pending.extend(node.named_children)
    return found


def _binary(left: Argument | None, op: str, right: Argument | None) -> Literal | None:
    if op == "+" and isinstance(left, Literal) and isinstance(right, Literal):
        if isinstance(left.value, str) or isinstance(right.value, str):
            text = f"{left.value}{right.value}"
            return Literal(text) if len(text) <= MAX_LITERAL else None
    return arithmetic(left, op, right, 2**53 - 1)


# Statements that can appear where `walk` finds them (in a class's static
# block or a namespace).
_STATEMENTS = frozenset(
    {
        "lexical_declaration",
        "variable_declaration",
        "if_statement",
        "for_statement",
        "for_in_statement",
        "while_statement",
        "do_statement",
        "try_statement",
        "switch_statement",
        "return_statement",
        "throw_statement",
        "expression_statement",
        "function_declaration",
        "class_declaration",
    }
)
# Nodes that are types where an expression could be.
_TYPES = frozenset(
    {
        "type_identifier",
        "nested_type_identifier",
        "generic_type",
        "predefined_type",
        "union_type",
        "intersection_type",
        "array_type",
        "tuple_type",
        "object_type",
        "function_type",
        "literal_type",
        "parenthesized_type",
        "type_query",
        "readonly_type",
        "conditional_type",
        "index_type_query",
        "lookup_type",
        "template_literal_type",
    }
)
