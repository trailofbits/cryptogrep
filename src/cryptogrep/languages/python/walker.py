"""
The Python walker: walks one file in the order its code runs, tracking what
names refer to on each path of control flow, and records a usage site for
each expression that names a catalog symbol.
"""

from __future__ import annotations

import bisect
import codecs
import dataclasses
import io
import re
import tokenize
from collections.abc import Callable, Generator, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Generic, TypeVar

import tree_sitter

from ...catalog import Catalog
from ...model import (
    MAX_LITERAL,
    Argument,
    Literal,
    Location,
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
from ...treesitter import Grammar, node_text

# Methods and fields are named `Type.member`.
SEPARATOR = "."

# What an expression names: a catalog symbol, a module, or a function or
# class of the scanned file.
Referent = Symbol | Module | LocalType | LocalFunction | None

# Targets that bind each name in them, e.g. `a, (b, *c) = v`.
PATTERNS = {
    "pattern_list",
    "tuple_pattern",
    "list_pattern",
    "tuple",
    "list",
    "expression_list",
    "parenthesized_expression",
    "list_splat_pattern",
    "list_splat",
}
# Expressions whose operands are walked from a stack: data files nest
# containers deeper than recursion allows.
CONTAINERS = {
    "list",
    "tuple",
    "set",
    "dictionary",
    "pair",
    "expression_list",
    "argument_list",
    "list_splat",
    "dictionary_splat",
    "subscript",
    "slice",
    "comparison_operator",
    "not_operator",
    "unary_operator",
    "string",
    "concatenated_string",
    "interpolation",
    "docstring",
}
# Statements that contain blocks.
COMPOUND = {
    "if_statement",
    "for_statement",
    "while_statement",
    "try_statement",
    "with_statement",
    "match_statement",
    "class_definition",
    "decorated_definition",
    "block",
}
COMPREHENSIONS = {
    "list_comprehension",
    "set_comprehension",
    "dictionary_comprehension",
    "generator_expression",
}
# Code that runs in scopes of its own.
FUNCTIONS = {"function_definition", "lambda", "class_definition"}
# Generic types of `typing` (and `typing_extensions`) whose first argument is
# the type of the value: `Optional[T]` holds a T or None, which a library
# call cannot be made on.
TRANSPARENT = {
    "Optional",
    "Final",
    "ClassVar",
    "Annotated",
    "Required",
    "NotRequired",
    "ReadOnly",
}
TYPING = ("typing", "typing_extensions")
CASTS = {f"{module}.cast" for module in TYPING}
# Decorators that return the function they decorate (or a property, whose
# value has the function's result type); others hide what a function is.
# Accessors of a property (`@key.setter`) are written `.setter`.
KEEP = {
    "staticmethod",
    "classmethod",
    "property",
    "abc.abstractmethod",
    "functools.cache",
    "functools.cached_property",
    "functools.lru_cache",
    "functools.wraps",
    *(
        f"{module}.{name}"
        for module in TYPING
        for name in ("overload", "override", "final")
    ),
}
PROPERTIES = {"property", "functools.cached_property"}
ACCESSORS = {".setter", ".deleter", ".getter"}


@dataclass(frozen=True)
class Function(LocalFunction):
    """
    A function of the scanned file, defined at `key` (its byte range).
    Calling a coroutine function (`async def`) gives an awaitable, which
    gives the result when awaited. `infer` finds the result type of a
    function without a result annotation from its `return` statements.
    """

    coroutine: bool = False
    key: tuple[int, int] = (0, 0)
    infer: Callable[[], Steps[Type | None]] | None = field(
        default=None, compare=False, hash=False
    )


@dataclass(frozen=True)
class Evaluated:
    """
    What an expression names, if anything, the type of its value, the type
    of the result of awaiting it, and its value where known: a literal, or
    the value of a site.
    """

    referent: Referent = None
    type: Type | None = None
    awaited: Type | None = None
    known: Argument | None = None


NOTHING = Evaluated()


T = TypeVar("T")


class _Task(Generic[T]):
    """
    A part of the walk that another part needs done before it continues:
    the walk of a statement, an expression or an annotation. Code nests
    these deeper than recursion allows, so each part is a generator that
    yields the tasks it needs, and the generators are run from a stack
    (`Walker.complete`). `result` is what `steps` returned.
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


@dataclass
class _Loop:
    """The states of control flow in which a loop's body ends early."""

    breaks: list[Scope] = field(default_factory=list)
    continues: list[Scope] = field(default_factory=list)


def _field(node: tree_sitter.Node, name: str) -> tree_sitter.Node | None:
    return node.child_by_field_name(name)


def _fields(node: tree_sitter.Node, name: str) -> list[tree_sitter.Node]:
    return node.children_by_field_name(name)


def _statements(node: tree_sitter.Node | None) -> list[tree_sitter.Node]:
    """The statements of a block, or of a clause's block (`except E: ...`)."""
    if node is None:
        return []
    if node.type == "block":
        return node.named_children
    for child in reversed(node.named_children):
        if child.type == "block":
            return child.named_children
    return []


def _single_path(binding: object) -> str | None:
    """The module path of a binding to exactly one module, e.g. `typing.cast`."""
    if isinstance(binding, Module) and len(binding.paths) == 1:
        return next(iter(binding.paths))
    return None


def _source_encoding(data: bytes) -> str:
    """The source encoding declared in a PEP 263 coding cookie, or UTF-8."""
    try:
        encoding, _ = tokenize.detect_encoding(io.BytesIO(data).readline)
    except (LookupError, SyntaxError, UnicodeDecodeError):
        return "utf-8"
    return encoding


class Walker:
    """
    Walks one Python file. Statements are walked in the order they run, each
    path of control flow in a fork of the scope, and the scope continues
    with the join of the paths that reach the end of the statement.
    Function bodies run later than the code around them, so they are walked
    after it, in scopes that see what the enclosing scopes ever bound.
    """

    def __init__(
        self, file: SourceFile, data: bytes, catalog: Catalog, grammar: Grammar
    ) -> None:
        self.file = file
        # The code being walked: the file, or a string annotation in it,
        # which starts `offset[0]` bytes and `offset[1]` lines into it.
        self.data = data
        self.encoding = _source_encoding(data)
        self.offset = (0, 0)
        self.file_data = data
        self._newlines: list[int] | None = None
        self.grammar = grammar
        self.catalog = catalog
        self.sites: list[UsageSite] = []
        # Modules imported with `from m import *`.
        self.star_modules: frozenset[str] = frozenset()
        # Function bodies waiting to be walked, in the order they were defined.
        self.deferred: list[Callable[[], None]] = []
        # Whether sites are recorded: not while a walk only collects types.
        self.recording = True
        self.loops: list[_Loop] = []
        # The scopes of comprehensions, which `:=` binds through.
        self.comprehensions: set[Scope] = set()
        # The class whose body is being walked, if any: functions defined
        # in it are its methods, and do not see the names it binds.
        self.owner: LocalType | None = None
        # The walks of the methods of `owner`'s body, and the types its
        # annotations give its fields.
        self.methods: list[Callable[[], None]] = []
        self.class_annotations: dict[str, Type | None] = {}
        # The class whose method is being walked, for `super()`.
        self.current_class: LocalType | None = None
        # While the methods of a class are walked for the types of the
        # fields they assign (`self.x = v`): the class, the types assigned
        # to each field, and the annotated types of fields.
        self.collecting: LocalType | None = None
        self.assigned_fields: dict[str, list[Type | None]] = {}
        self.annotated_fields: dict[str, Type | None] = {}
        # The walks of the functions nested in those methods.
        self.nested_bodies: list[Callable[[], None]] = []
        # The `isinstance(name, T)` calls walked: the name and the type.
        self.checks: dict[tuple[int, int], tuple[str, Type]] = {}
        # The narrowings of the conditions found since a check last changed:
        # each operand of nested `and` and `or` chains is asked for them
        # once for each chain it is nested in.
        self.found_narrowings: dict[
            tuple[int, int], tuple[dict[str, Type], dict[str, Type]]
        ] = {}
        # While a function's result type is inferred: the types it returns.
        self.returns: list[Type | None] | None = None
        # The inferred result types, once the code around every function
        # has run (it is walked first), and the functions being inferred.
        self.final = False
        self.inferred: dict[tuple[int, int], Type | None] = {}
        self.inferring: set[tuple[int, int]] = set()
        # The classes whose fields' types are known; for each, the types it
        # gives its fields itself and the fields it annotates. And the
        # classes waiting for their fields to be collected, with the walks
        # of their methods and their annotations.
        self.collected: set[LocalType] = set()
        self.own_fields: dict[LocalType, dict[str, Type | None]] = {}
        self.annotated_names: dict[LocalType, set[str]] = {}
        self.uncollected: list[
            tuple[LocalType, list[Callable[[], None]], dict[str, Type | None]]
        ] = []

    def decode(self, data: bytes) -> str:
        return data.decode(self.encoding, errors="replace")

    def text(self, node: tree_sitter.Node) -> str:
        return self.decode(self.data[node.start_byte : node.end_byte])

    @contextmanager
    def dry_run(self) -> Generator[None]:
        """Walks code only for what it binds, recording no sites."""
        recording = self.recording
        self.recording = False
        try:
            yield
        finally:
            self.recording = recording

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

    # Module and function bodies.

    def module(self, root: tree_sitter.Node) -> None:
        scope = Scope()
        declared = _first_declarations([root], {"global_statement"}, self.data)
        self.complete(self.body(root.named_children, scope, declared))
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

    def body(
        self,
        nodes: list[tree_sitter.Node],
        scope: Scope,
        declared: dict[str, int],
    ) -> Steps[bool]:
        """
        Walks a module or function body. `declared` maps names it binds that
        other functions declare `global` or `nonlocal` to the position of
        the first declaration: those functions may rebind them whenever they
        run, so the names are unknown to closures, and in the body from the
        declaration on.
        """
        for name in declared:
            scope.bind(name, UNKNOWN)
            scope.unbind(name)
        marks = sorted((position, name) for name, position in declared.items())
        return (yield from self.block(nodes, scope, marks))

    def block(
        self,
        nodes: list[tree_sitter.Node],
        scope: Scope,
        marks: list[tuple[int, str]] | None = None,
    ) -> Steps[bool]:
        """
        Walks statements in `scope`; returns whether the path ended (in a
        `return`, `raise`, `break` or `continue`). Statements after the end
        are still walked for sites, in a copy of the scope. Names in `marks`
        become unknown before the statement that contains their position.
        Compound statements are tasks of their own: code nests blocks deeper
        than recursion allows.
        """
        pending = list(marks or [])
        ended = False
        dead: Scope | None = None
        for node in nodes:
            while pending and pending[0][0] < node.end_byte:
                scope.bind(pending.pop(0)[1], UNKNOWN)
            if not ended:
                ended = yield from self.statement(node, scope)
                continue
            if dead is None:
                dead = scope.fork()
            loops = self.loops
            self.loops = [_Loop()]
            yield from self.statement(node, dead)
            self.loops = loops
        return ended

    def statement(self, node: tree_sitter.Node, scope: Scope) -> Steps[bool]:
        """Walks a statement; returns whether the path ends in it."""
        kind = node.type
        if kind in COMPOUND:
            return (yield from _nested(self.compound_statement(node, scope)))
        if kind == "import_statement":
            self.import_statement(node, scope)
        elif kind == "import_from_statement":
            self.import_from(node, scope)
        elif kind == "assignment":
            yield from self.assignment(node, scope)
        elif kind == "augmented_assignment":
            yield from self.augmented_assignment(node, scope)
        elif kind == "function_definition":
            yield from self.function_definition(node, scope)
        elif kind == "delete_statement":
            yield from self.delete_statement(node, scope)
        elif kind == "return_statement":
            value = node.named_children[0] if node.named_children else None
            returned = None
            if value is not None:
                returned = (yield from self.evaluate(value, scope)).type
            if self.returns is not None:
                self.returns.append(returned)
            return True
        elif kind == "raise_statement":
            yield from self.walk(node, scope)
            return True
        elif kind in ("break_statement", "continue_statement"):
            if self.loops:
                loop = self.loops[-1]
                exits = loop.breaks if kind == "break_statement" else loop.continues
                exits.append(scope.fork())
            return True
        elif kind == "assert_statement":
            yield from self.walk(node, scope)
            if node.named_children:
                for name, checked in self.narrowings(node.named_children[0])[0].items():
                    self.narrow(scope, name, checked)
        elif kind not in (
            "comment",
            "future_import_statement",
            "global_statement",
            "nonlocal_statement",
            "pass_statement",
        ):
            yield from self.evaluate(node, scope)
        return False

    def compound_statement(self, node: tree_sitter.Node, scope: Scope) -> Steps[bool]:
        """Walks a statement that contains blocks; returns whether the path ends."""
        kind = node.type
        if kind == "if_statement":
            return (yield from self.if_statement(node, scope))
        if kind == "for_statement":
            return (yield from self.for_statement(node, scope))
        if kind == "while_statement":
            return (yield from self.while_statement(node, scope))
        if kind == "try_statement":
            return (yield from self.try_statement(node, scope))
        if kind == "with_statement":
            return (yield from self.with_statement(node, scope))
        if kind == "match_statement":
            return (yield from self.match_statement(node, scope))
        if kind == "class_definition":
            yield from self.class_definition(node, scope)
            return False
        if kind == "decorated_definition":
            yield from self.decorated_definition(node, scope)
            return False
        return (yield from self.block(node.named_children, scope))

    # Imports.

    def import_statement(self, node: tree_sitter.Node, scope: Scope) -> None:
        for name in _fields(node, "name"):
            if name.type == "aliased_import":
                path = _field(name, "name")
                alias = _field(name, "alias")
                if path is not None and alias is not None:
                    scope.bind(self.text(alias), Module(frozenset({self.text(path)})))
            else:
                # `import a.b.c` binds `a`.
                top = self.text(name).split(".")[0]
                scope.bind(top, Module(frozenset({top})))

    def import_from(self, node: tree_sitter.Node, scope: Scope) -> None:
        module_node = _field(node, "module_name")
        relative = module_node is None or module_node.type == "relative_import"
        module = "" if module_node is None else self.text(module_node)
        if any(child.type == "wildcard_import" for child in node.children):
            if not relative:
                self.star_modules |= {module}
            return
        for name in _fields(node, "name"):
            imported = name
            bound = name
            if name.type == "aliased_import":
                imported = _field(name, "name") or name
                bound = _field(name, "alias") or name
            if relative:
                # A module of the scanned project.
                scope.bind(self.text(bound), UNKNOWN)
                continue
            member = self.module_member(module, self.text(imported))
            scope.bind(self.text(bound), member)

    def module_member(self, module: str, name: str) -> Symbol | Module:
        """
        What `name` in `module` is, as Python looks it up: an attribute of the
        module if a catalog knows it, and otherwise a submodule.
        """
        symbol = Symbol(name, frozenset({module}))
        if self.catalog.declares(symbol) or self.catalog.field_type(symbol):
            return symbol
        return Module(frozenset({f"{module}.{name}"}))

    # Assignments.

    def assignment(self, node: tree_sitter.Node, scope: Scope) -> Steps[None]:
        # `a = b = v` nests assignments on the right.
        targets: list[tree_sitter.Node] = []
        annotation = _field(node, "type")
        right: tree_sitter.Node | None = node
        while right is not None and right.type == "assignment":
            if (left := _field(right, "left")) is not None:
                targets.append(left)
            right = _field(right, "right")
        declared = None
        if annotation is not None:
            declared = yield from self.annotation(annotation, scope)
        if (
            annotation is not None
            and self.owner is not None
            and targets
            and targets[0].type == "identifier"
        ):
            # An annotated class attribute gives the type of the field.
            self.class_annotations[self.text(targets[0])] = declared
        if right is None:
            # `a: T` binds nothing, but says what `a` holds.
            if declared is not None and targets and targets[0].type == "identifier":
                scope.bind(self.text(targets[0]), Value(declared))
            return
        value = yield from self.evaluate(right, scope)
        for target in targets:
            if declared is not None:
                typed = Evaluated(None, declared)
                yield from self.assign(target, typed, scope, annotated=True)
            elif right.type == "none" and target.type == "identifier":
                # Using `None` as a library value fails, so no code that runs
                # does: where the name is used, other paths' bindings hold.
                scope.unbind(self.text(target))
            else:
                yield from self.assign(target, value, scope, none=right.type == "none")

    def assign(
        self,
        target: tree_sitter.Node,
        value: Evaluated,
        scope: Scope,
        annotated: bool = False,
        none: bool = False,
    ) -> Steps[None]:
        """
        Binds the names in `target` to `value`, or to unknown values in
        patterns. `value` is an annotated type, or `None`.
        """
        while target.type == "parenthesized_expression" and target.named_children:
            target = target.named_children[0]
        if target.type == "identifier":
            scope.bind(self.text(target), self.binding(value))
            return
        if target.type == "attribute":
            yield from self.assign_attribute(target, value, scope, annotated, none)
            return
        if target.type not in PATTERNS:
            yield from self.evaluate(target, scope)
            return
        pending = [target]
        while pending:
            current = pending.pop()
            for child in current.named_children:
                if child.type == "identifier":
                    scope.bind(self.text(child), UNKNOWN)
                elif child.type in PATTERNS:
                    pending.append(child)
                else:
                    yield from self.evaluate(child, scope)

    def assign_attribute(
        self,
        target: tree_sitter.Node,
        value: Evaluated,
        scope: Scope,
        annotated: bool,
        none: bool,
    ) -> Steps[None]:
        """`x.name = value`: a site for the field, and a field of a class."""
        operand = _field(target, "object")
        name = _field(target, "attribute")
        if operand is None or name is None:
            return
        owner = yield from self.evaluate(operand, scope)
        local = self.collecting
        if local is not None and local in (owner.type, owner.referent):
            # `self.name = value` or `cls.name = value` in a method.
            if annotated:
                self.annotated_fields[self.text(name)] = value.type
            elif not none:
                self.assigned_fields.setdefault(self.text(name), []).append(value.type)
        field = self.member(owner, self.text(name), target)
        if isinstance(field.known, SiteValue):
            index = field.known.site
            self.sites[index] = dataclasses.replace(
                self.sites[index], syntax=Syntax.WRITE
            )

    def binding(self, value: Evaluated) -> Binding:
        """What a name assigned `value` refers to."""
        referent = value.referent
        if isinstance(referent, (Module, LocalType, LocalFunction)):
            return referent
        if isinstance(referent, Symbol) and (
            self.catalog.is_type(referent) or self.catalog.field_type(referent) is None
        ):
            # A function or class named without calling it: an alias.
            return referent
        return Value(value.type, value.known)

    def augmented_assignment(self, node: tree_sitter.Node, scope: Scope) -> Steps[None]:
        if (right := _field(node, "right")) is not None:
            yield from self.evaluate(right, scope)
        left = _field(node, "left")
        if left is not None and left.type == "identifier":
            scope.bind(self.text(left), UNKNOWN)
        elif left is not None:
            yield from self.assign(left, NOTHING, scope)

    def delete_statement(self, node: tree_sitter.Node, scope: Scope) -> Steps[None]:
        pending = list(node.named_children)
        while pending:
            target = pending.pop()
            if target.type == "identifier":
                scope.unbind(self.text(target))
            elif target.type in PATTERNS:
                pending.extend(target.named_children)
            else:
                yield from self.evaluate(target, scope)

    # Compound statements.

    def if_statement(self, node: tree_sitter.Node, scope: Scope) -> Steps[bool]:
        branches: list[Scope] = []
        # The state in which no condition so far held.
        rest: Scope | None = scope.fork()
        for clause in [node, *_fields(node, "alternative")]:
            assert rest is not None
            if clause.type == "else_clause":
                body = _statements(_field(clause, "body"))
                if not (yield from self.block(body, rest)):
                    branches.append(rest)
                rest = None
                break
            taken = rest
            if (condition := _field(clause, "condition")) is not None:
                yield from self.evaluate(condition, rest)
                holds, fails = self.narrowings(condition)
                taken = self.narrowed(rest, holds)
                rest = self.narrowed(rest, fails)
            taken = taken.fork() if taken is rest else taken
            consequence = _statements(_field(clause, "consequence"))
            if not (yield from self.block(consequence, taken)):
                branches.append(taken)
        if rest is not None:
            branches.append(rest)
        scope.join(branches)
        return not branches

    def entry(self, scope: Scope, nodes: list[tree_sitter.Node]) -> Scope:
        """
        A fork of `scope` in which the names that `nodes` bind are unknown:
        the state at the start of a loop's iteration, which sees what earlier
        iterations bound.
        """
        entry = scope.fork()
        for name in sorted(_bound_names(nodes, self.data)):
            entry.forget(name)
        return entry

    def loop(
        self, node: tree_sitter.Node, scope: Scope, entry: Scope, exits: list[Scope]
    ) -> Steps[bool]:
        """
        Walks a loop's body from `entry`, then its `else` clause. `exits` are
        the states in which the loop's condition ends it before an iteration.
        """
        loop = _Loop()
        self.loops.append(loop)
        ended = yield from self.block(_statements(_field(node, "body")), entry)
        self.loops.pop()
        exits = exits + ([] if ended else [entry]) + loop.continues
        alternative = _field(node, "alternative")
        if alternative is not None:
            otherwise = scope.fork()
            otherwise.join(exits)
            nodes = _statements(_field(alternative, "body"))
            exits = [] if (yield from self.block(nodes, otherwise)) else [otherwise]
        branches = exits + loop.breaks
        scope.join(branches)
        return not branches

    def for_statement(self, node: tree_sitter.Node, scope: Scope) -> Steps[bool]:
        if (right := _field(node, "right")) is not None:
            yield from self.evaluate(right, scope)
        entry = self.entry(scope, _statements(_field(node, "body")))
        if (left := _field(node, "left")) is not None:
            # Element types are not tracked.
            yield from self.assign(left, NOTHING, entry)
        return (yield from self.loop(node, scope, entry, [scope.fork()]))

    def while_statement(self, node: tree_sitter.Node, scope: Scope) -> Steps[bool]:
        condition = _field(node, "condition")
        nodes = _statements(_field(node, "body"))
        entry = self.entry(scope, [*nodes, *([condition] if condition else [])])
        if condition is not None:
            yield from self.evaluate(condition, entry)
        # `while True:` ends only through `break`.
        forever = condition is not None and condition.type == "true"
        exits = [] if forever else [entry.fork()]
        return (yield from self.loop(node, scope, entry, exits))

    def try_statement(self, node: tree_sitter.Node, scope: Scope) -> Steps[bool]:
        nodes = _statements(_field(node, "body"))
        body = scope.fork(trace=True)
        body_ended = yield from self.block(nodes, body)
        # An exception can come from any point of the body: a name it binds
        # holds its value from before the statement or any value the body
        # gave it.
        handler_entry = scope.fork()
        for name, binding in body.trace().items():
            before = scope.lookup(name)
            joined = binding if before is None else join_bindings(before, binding)
            handler_entry.narrow(name, joined)
        normal: list[Scope] = []
        otherwise: tree_sitter.Node | None = None
        final: tree_sitter.Node | None = None
        for clause in node.named_children:
            if clause.type in ("except_clause", "except_group_clause"):
                handler = handler_entry.fork()
                if not (yield from self.except_clause(clause, handler)):
                    normal.append(handler)
            elif clause.type == "else_clause":
                otherwise = clause
            elif clause.type == "finally_clause":
                final = clause
        if not body_ended and otherwise is not None:
            alternative = _statements(_field(otherwise, "body"))
            body_ended = yield from self.block(alternative, body)
        if not body_ended:
            normal.append(body)
        if final is None:
            scope.join(normal)
            return not normal
        # `finally` also runs when an exception leaves the statement, from
        # any point of the body; on that path the statement ends there. So
        # its sites are found in the join of all paths, and the state after
        # the statement in the join of the paths that continue.
        everywhere = scope.fork()
        everywhere.join([*normal, handler_entry])
        if (yield from self.block(_statements(final), everywhere)) or not normal:
            scope.join([])
            return True
        after = scope.fork()
        after.join(normal)
        with self.dry_run():
            yield from self.block(_statements(final), after)
        scope.join([after])
        return False

    def except_clause(self, clause: tree_sitter.Node, handler: Scope) -> Steps[bool]:
        """Walks an `except` clause in `handler`; returns whether its path ends."""
        value = _field(clause, "value")
        if value is not None and value.type == "as_pattern":
            if value.named_children:
                yield from self.evaluate(value.named_children[0], handler)
            if (alias := _field(value, "alias")) is not None:
                for target in alias.named_children:
                    yield from self.assign(target, NOTHING, handler)
        elif value is not None:
            yield from self.evaluate(value, handler)
        return (yield from self.block(_statements(clause), handler))

    def with_statement(self, node: tree_sitter.Node, scope: Scope) -> Steps[bool]:
        for clause in node.named_children:
            if clause.type != "with_clause":
                continue
            for item in clause.named_children:
                value = _field(item, "value")
                if value is None:
                    continue
                if value.type == "as_pattern" and value.named_children:
                    # `__enter__` is taken to return the object itself.
                    entered = yield from self.evaluate(value.named_children[0], scope)
                    if (alias := _field(value, "alias")) is not None:
                        for target in alias.named_children:
                            yield from self.assign(target, entered, scope)
                else:
                    yield from self.evaluate(value, scope)
        return (yield from self.block(_statements(_field(node, "body")), scope))

    def match_statement(self, node: tree_sitter.Node, scope: Scope) -> Steps[bool]:
        if (subject := _field(node, "subject")) is not None:
            yield from self.evaluate(subject, scope)
        # The state in which no case matched.
        branches = [scope.fork()]
        body = _field(node, "body")
        for case in _fields(body, "alternative") if body else []:
            branch = scope.fork()
            for child in case.named_children:
                if child.type == "case_pattern":
                    for name in sorted(_captures(child, self.data)):
                        branch.bind(name, UNKNOWN)
                elif child.type == "if_clause":
                    yield from self.walk(child, branch)
            consequence = _statements(_field(case, "consequence"))
            if not (yield from self.block(consequence, branch)):
                branches.append(branch)
        scope.join(branches)
        return False

    # Functions and classes.

    def closure_parent(self, scope: Scope) -> Scope:
        """The scope that a function defined in `scope` sees: not a class body."""
        if self.owner is not None and scope.parent is not None:
            return scope.parent
        return scope

    def decorated_definition(self, node: tree_sitter.Node, scope: Scope) -> Steps[None]:
        decorators: list[str | None] = []
        for decorator in node.named_children:
            if decorator.type == "decorator":
                yield from self.walk(decorator, scope)
                decorators.append((yield from self.decorator_name(decorator, scope)))
        definition = _field(node, "definition")
        if definition is not None and definition.type == "class_definition":
            yield from self.class_definition(definition, scope)
        elif definition is not None:
            yield from self.function_definition(definition, scope, decorators)

    def decorator_name(self, node: tree_sitter.Node, scope: Scope) -> Steps[str | None]:
        """
        The name of the function a decorator calls: a built-in function's
        name, a module path (`functools.cache`), or `.setter` and the like
        for property accessors.
        """
        expression = node.named_children[0] if node.named_children else None
        if expression is not None and expression.type == "call":
            # `@functools.lru_cache(maxsize=2)`.
            expression = _field(expression, "function")
        if expression is None:
            return None
        text = self.text(expression)
        if expression.type == "identifier" and scope.lookup(text) is None:
            return text
        if expression.type == "attribute" and (name := _field(expression, "attribute")):
            if f".{self.text(name)}" in ACCESSORS:
                return f".{self.text(name)}"
        with self.dry_run():
            return _single_path((yield from self.evaluate(expression, scope)).referent)

    def function_definition(
        self,
        node: tree_sitter.Node,
        scope: Scope,
        decorators: list[str | None] | None = None,
    ) -> Steps[None]:
        decorators = decorators or []
        parameters = _field(node, "parameters")
        names = []
        if parameters is not None:
            names = yield from self.parameters(parameters, scope)
        returns: tuple[Type | None, ...] = ()
        if (result := _field(node, "return_type")) is not None:
            returns = ((yield from self.annotation(result, scope)),)
        coroutine = any(child.type == "async" for child in node.children)
        owner = self.owner
        nodes = _statements(_field(node, "body"))
        parent = self.closure_parent(scope)
        key = (node.start_byte, node.end_byte)
        infer = None
        if result is None:

            def infer() -> Steps[Type | None]:
                return self.infer(key, nodes, parent, names, owner)

        if (name := _field(node, "name")) is not None and not (
            ACCESSORS & set(decorators)
        ):
            literal = None
            if not names and not decorators and not coroutine and len(nodes) == 1:
                statement = nodes[0]
                if (
                    statement.type == "return_statement"
                    and statement.named_child_count == 1
                ):
                    literal = self.literal(statement.named_children[0])
            binding: Binding = Function(returns, coroutine, key, infer, literal=literal)
            if not all(decorator in KEEP for decorator in decorators):
                binding = UNKNOWN
            elif owner is not None and PROPERTIES & set(decorators):
                binding = Value(returns[0] if returns else None)
            scope.bind(self.text(name), binding)
        if owner is not None and names and "staticmethod" not in decorators:
            # `self`, or `cls` of a class method.
            first = names[0][0]
            names[0] = (first, owner if "classmethod" in decorators else Value(owner))

        def walk_body() -> None:
            self.complete(self.function_body(nodes, parent, names, owner))

        if self.recording:
            (self.methods if owner is not None else self.deferred).append(walk_body)
        elif self.collecting is not None and owner is None:
            # A function nested in a method can assign the fields too.
            self.nested_bodies.append(walk_body)

    def parameters(
        self, node: tree_sitter.Node, scope: Scope
    ) -> Steps[list[tuple[str, Binding]]]:
        """
        Walks the defaults and annotations of a parameter list, which run
        when the function is defined, and returns its names' bindings.
        """
        names: list[tuple[str, Binding]] = []
        for parameter in node.named_children:
            binding: Binding = UNKNOWN
            if (value := _field(parameter, "value")) is not None:
                yield from self.evaluate(value, scope)
            if (annotation := _field(parameter, "type")) is not None:
                declared = yield from self.annotation(annotation, scope)
                binding = UNKNOWN if declared is None else Value(declared)
            if (name := _parameter_name(parameter)) is not None:
                names.append((self.text(name), binding))
        return names

    def infer(
        self,
        key: tuple[int, int],
        nodes: list[tree_sitter.Node],
        parent: Scope,
        parameters: list[tuple[str, Binding]],
        owner: LocalType | None,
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
        if (
            not self.final
            or (owner is not None and owner not in self.collected)
            or key in self.inferring
            or any(node.type == "yield" for node in _walk_scope(nodes))
        ):
            return None
        saved = self.returns, self.loops, self.collecting
        self.returns, self.loops, self.collecting = [], [], None
        self.inferring.add(key)
        try:
            with self.dry_run():
                body = self.function_body(nodes, parent, parameters, owner)
                ended = yield from _nested(body)
            returned = self.returns
        finally:
            self.inferring.discard(key)
            self.returns, self.loops, self.collecting = saved
        if not ended or not returned:
            result = None
        else:
            result = returned[0]
            for value in returned[1:]:
                result = join_types(result, value)
        self.inferred[key] = result
        return result

    def function_body(
        self,
        nodes: list[tree_sitter.Node],
        parent: Scope,
        parameters: list[tuple[str, Binding]],
        owner: LocalType | None = None,
    ) -> Steps[bool]:
        """
        Walks a function's body, which runs after the code around it; `owner`
        is the class of a method. Returns whether every path through it ends
        in a `return` or `raise`.
        """
        outside = _first_declarations(
            nodes, {"global_statement", "nonlocal_statement"}, self.data, nested=False
        )
        local = _bound_names(nodes, self.data) | {name for name, _ in parameters}
        local -= set(outside)
        scope = Scope(parent, closure=True, local_names=frozenset(local))
        for name, binding in parameters:
            scope.bind(name, binding)
        declared = _first_declarations(nodes, {"nonlocal_statement"}, self.data)
        saved = self.owner, self.current_class
        self.owner, self.current_class = None, owner
        ended = yield from self.body(
            nodes, scope, {n: p for n, p in declared.items() if n in local}
        )
        self.owner, self.current_class = saved
        return ended

    def class_definition(self, node: tree_sitter.Node, scope: Scope) -> Steps[None]:
        name = _field(node, "name")
        local = LocalType(self.text(name) if name is not None else "")
        if (superclasses := _field(node, "superclasses")) is not None:
            for argument in superclasses.named_children:
                base = (yield from self.evaluate(argument, scope)).referent
                if isinstance(base, LocalType) or (
                    isinstance(base, Symbol) and self.catalog.is_type(base)
                ):
                    local.embedded.append(base)
        # The class body runs now, in a scope of its own.
        inner = Scope(scope)
        saved = self.owner, self.methods, self.class_annotations
        self.owner, self.methods, self.class_annotations = local, [], {}
        yield from self.block(_statements(_field(node, "body")), inner)
        methods, annotations = self.methods, self.class_annotations
        self.owner, self.methods, self.class_annotations = saved
        for member, binding in inner.names().items():
            if isinstance(binding, LocalFunction):
                local.methods[member] = binding
            elif isinstance(binding, Value):
                local.fields[member] = binding.type
        if name is not None:
            scope.bind(self.text(name), local)
        if self.recording:
            self.uncollected.append((local, methods, annotations))
            self.deferred.extend(methods)

    def collect_classes(self) -> None:
        """
        Collects the types of the fields of the classes defined since the
        last collection, then gives each class's fields the join of the
        types that it, its bases and its subclasses give them: a method of
        a base class can run on an object of a subclass, and the other way
        round. A class keeps the types of the fields it or a base annotates.
        """
        if not self.uncollected:
            return
        uncollected, self.uncollected = self.uncollected, []
        for local, methods, annotated in uncollected:
            self.collect_fields(local, methods, annotated)
        subclasses: dict[LocalType, list[LocalType]] = {}
        for local in self.own_fields:
            for base in local.embedded:
                if isinstance(base, LocalType):
                    subclasses.setdefault(base, []).append(local)
        for local, own in self.own_fields.items():
            bases = _related(local, lambda t: t.embedded)
            related = [*bases, *_related(local, lambda t: subclasses.get(t, []))]
            kept = self.annotated_names[local].union(
                *(self.annotated_names.get(base, set()) for base in bases)
            )
            types: dict[str, list[Type | None]] = {}
            for other in related:
                for name, value_type in self.own_fields.get(other, {}).items():
                    types.setdefault(name, []).append(value_type)
            for name, others in types.items():
                if name in kept:
                    continue
                joined = own[name] if name in own else others[0]
                for value_type in others:
                    joined = join_types(joined, value_type)
                local.fields[name] = joined

    def collect_fields(
        self,
        local: LocalType,
        methods: list[Callable[[], None]],
        annotations: dict[str, Type | None],
    ) -> None:
        """
        Walks the methods of a class, and the functions nested in them,
        without recording sites, for the types of the fields they assign:
        the annotated type, else the join of every assignment and the class
        body's binding. Assignments of `None` do not count, since a library
        value cannot be used as `None`.
        """
        saved = self.collecting, self.assigned_fields, self.annotated_fields
        nested = self.nested_bodies
        self.collecting, self.assigned_fields, self.annotated_fields = local, {}, {}
        self.nested_bodies = []
        with self.dry_run():
            for method in methods:
                method()
            # Nested functions run after the code around them.
            index = 0
            while index < len(self.nested_bodies):
                self.nested_bodies[index]()
                index += 1
        for name, types in self.assigned_fields.items():
            if name in local.fields:
                types = [local.fields[name], *types]
            joined = types[0]
            for value_type in types[1:]:
                joined = join_types(joined, value_type)
            local.fields[name] = joined
        local.fields.update(annotations)
        local.fields.update(self.annotated_fields)
        self.collected.add(local)
        self.own_fields[local] = dict(local.fields)
        self.annotated_names[local] = {*annotations, *self.annotated_fields}
        self.collecting, self.assigned_fields, self.annotated_fields = saved
        self.nested_bodies = nested

    # Expressions.

    def walk(self, node: tree_sitter.Node, scope: Scope) -> Steps[None]:
        """
        Walks the expressions in `node` for sites. Nested containers are
        walked from a stack.
        """
        pending = list(reversed(node.named_children))
        while pending:
            child = pending.pop()
            if child.type in CONTAINERS:
                pending.extend(reversed(child.named_children))
            else:
                yield from self.evaluate(child, scope)

    def evaluate(self, node: tree_sitter.Node, scope: Scope) -> Steps[Evaluated]:
        """
        Walks the expression `node`, as a task of its own unless it is a
        name or has no parts; returns what it names and its type.
        """
        if node.type == "identifier":
            return self.identifier(node, scope)
        if not node.named_child_count:
            # A number or a keyword such as `None`.
            return (
                Evaluated(known=self.literal(node))
                if node.type == "integer"
                else NOTHING
            )
        return (yield from _nested(self.expression(node, scope)))

    def formatted(self, node: tree_sitter.Node, scope: Scope) -> Steps[Evaluated]:
        """Fold plain interpolations while still walking unsupported substitutions."""
        text = ""
        valid = True
        for part in node.named_children:
            if part.type == "string_content":
                chunk = self.text(part)
                valid = valid and "\\" not in chunk
                text += chunk
            elif (
                part.type == "interpolation"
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
        if kind == "identifier":
            return self.identifier(node, scope)
        if kind in ("attribute", "call"):
            return (yield from self.chain(node, scope))
        if kind == "parenthesized_expression":
            while node.type == "parenthesized_expression" and node.named_children:
                node = node.named_children[0]
            return (yield from self.evaluate(node, scope))
        if kind == "binary_operator":
            left = _field(node, "left")
            right = _field(node, "right")
            operator = _field(node, "operator")
            if not left or not right or not operator:
                return NOTHING
            a = yield from self.evaluate(left, scope)
            b = yield from self.evaluate(right, scope)
            if operator.type == "/":
                return NOTHING
            return Evaluated(
                known=arithmetic(a.known, operator.type, b.known, 2**256 - 1)
            )
        if kind == "boolean_operator":
            # `a or b` is one of its operands.
            joined = yield from self.operators(node, scope)
            return Evaluated(None, joined)
        if kind == "conditional_expression":
            return (yield from self.conditional(node, scope))
        if kind == "await":
            awaited: list[Evaluated] = []
            for child in node.named_children:
                awaited.append((yield from self.evaluate(child, scope)))
            return Evaluated(None, awaited[0].awaited if len(awaited) == 1 else None)
        if kind == "named_expression":
            return (yield from self.named_expression(node, scope))
        if kind == "keyword_argument":
            if (value := _field(node, "value")) is not None:
                yield from self.evaluate(value, scope)
            return NOTHING
        if kind == "string" and any(
            c.type == "interpolation" for c in node.named_children
        ):
            return (yield from self.formatted(node, scope))
        if kind in ("string", "concatenated_string", "integer"):
            yield from self.walk(node, scope)
            return Evaluated(known=self.literal(node))
        if kind == "lambda":
            yield from self.lambda_expression(node, scope)
            return NOTHING
        if kind in COMPREHENSIONS:
            yield from self.comprehension(node, scope)
            return NOTHING
        yield from self.walk(node, scope)
        return NOTHING

    def operators(self, node: tree_sitter.Node, scope: Scope) -> Steps[Type | None]:
        """
        Walks a chain of binary or boolean operators and returns the join of
        the operands' types. Generated code chains thousands of operands, so
        the left operands are walked in a loop.
        """
        operands: list[tree_sitter.Node] = []
        left: tree_sitter.Node | None = node
        while left is not None and left.type == node.type:
            if (right := _field(left, "right")) is not None:
                operands.append(right)
            left = _field(left, "left")
        if left is not None:
            operands.append(left)
        operands.reverse()
        # In `a and b`, `b` runs only where `a` holds; in `a or b`, where `a`
        # fails. Checks narrow later operands of a chain of one operator.
        operators = {
            child.type
            for current in _chain(node)
            for child in current.children
            if child.type in ("and", "or")
        }
        current = scope
        joined: Type | None = None
        for index, operand in enumerate(operands):
            value = (yield from self.evaluate(operand, current)).type
            joined = value if index == 0 else join_types(joined, value)
            if node.type != "boolean_operator" or len(operators) != 1:
                continue
            holds, fails = self.narrowings(operand)
            checked = holds if "and" in operators else fails
            if checked and index + 1 < len(operands):
                current = self.narrowed(current, checked)
        if current is not scope:
            scope.join([scope.fork(), current])
        return joined

    def narrowings(
        self, condition: tree_sitter.Node
    ) -> tuple[dict[str, Type], dict[str, Type]]:
        """
        The types that `isinstance` checks in a walked condition give names
        where it holds, and where it fails. Operands of `and` and `or` are
        checked from a stack: each pending check names where the types go if
        it holds and if it fails, which `not` swaps.
        """
        top = (condition.start_byte, condition.end_byte)
        if top in self.found_narrowings:
            return self.found_narrowings[top]
        holds: dict[str, Type] = {}
        fails: dict[str, Type] = {}
        pending: list[
            tuple[tree_sitter.Node, dict[str, Type] | None, dict[str, Type] | None]
        ] = [(condition, holds, fails)]
        while pending:
            condition, if_holds, if_fails = pending.pop()
            found = self.found_narrowings.get(
                (condition.start_byte, condition.end_byte)
            )
            if found is not None:
                if if_holds is not None:
                    if_holds.update(found[0])
                if if_fails is not None:
                    if_fails.update(found[1])
                continue
            while condition.type in ("parenthesized_expression", "not_operator"):
                if condition.type == "not_operator":
                    if_holds, if_fails = if_fails, if_holds
                    argument = _field(condition, "argument")
                else:
                    children = condition.named_children
                    argument = children[0] if children else None
                if argument is None:
                    break
                condition = argument
            if condition.type == "call":
                check = self.checks.get((condition.start_byte, condition.end_byte))
                if check is not None and if_holds is not None:
                    if_holds[check[0]] = check[1]
            elif condition.type == "boolean_operator":
                links = _chain(condition)
                operators = {
                    c.type for n in links for c in n.children if c.type in ("and", "or")
                }
                if len(operators) != 1:
                    continue
                operands = [_field(n, "right") for n in links]
                operands.append(_field(links[-1], "left"))
                # `a and b` holds where both hold; `a or b` fails where both fail.
                into = (if_holds, None) if "and" in operators else (None, if_fails)
                for operand in reversed(operands):
                    if operand is not None:
                        pending.append((operand, *into))
        self.found_narrowings[top] = holds, fails
        return holds, fails

    def narrowed(self, scope: Scope, checked: dict[str, Type]) -> Scope:
        """A fork of `scope` in which the `checked` names have their types."""
        if not checked:
            return scope
        fork = scope.fork()
        for name, checked_type in checked.items():
            self.narrow(fork, name, checked_type)
        return fork

    def narrow(self, scope: Scope, name: str, checked: Type) -> None:
        binding = scope.lookup(name)
        if isinstance(binding, Value):
            scope.narrow(name, Value(checked, binding.known))

    def conditional(self, node: tree_sitter.Node, scope: Scope) -> Steps[Evaluated]:
        """Each test runs only on the false path of the preceding test."""
        remaining = scope.fork()
        completed: Scope | None = None
        alternatives = []
        while node.type == "conditional_expression":
            parts = [c for c in node.named_children if c.type != "comment"]
            if len(parts) != 3:
                for part in parts:
                    yield from self.evaluate(part, remaining)
                scope.join([completed, remaining] if completed else [remaining])
                return NOTHING
            yes, condition, node = parts
            yield from self.evaluate(condition, remaining)
            path = remaining.fork()
            alternatives.append((yield from self.evaluate(yes, path)))
            if completed is None:
                completed = path
            else:
                completed.join([completed, path])
        result = yield from self.evaluate(node, remaining)
        scope.join([completed, remaining] if completed else [remaining])
        joined, known = result.type, result.known
        for other in reversed(alternatives):
            joined = join_types(other.type, joined)
            if other.known != known:
                known = None
        return Evaluated(None, joined, known=known)

    def named_expression(
        self, node: tree_sitter.Node, scope: Scope
    ) -> Steps[Evaluated]:
        value = _field(node, "value")
        result = NOTHING
        if value is not None:
            result = yield from self.evaluate(value, scope)
        if (name := _field(node, "name")) is not None:
            # `:=` binds in the enclosing function, also in a comprehension.
            target = scope
            while target in self.comprehensions and target.parent is not None:
                target = target.parent
            target.bind(self.text(name), self.binding(result))
        return result

    def lambda_expression(self, node: tree_sitter.Node, scope: Scope) -> Steps[None]:
        parameters = _field(node, "parameters")
        names = []
        if parameters is not None:
            names = yield from self.parameters(parameters, scope)
        body = _field(node, "body")
        if body is None or not self.recording:
            return
        parent = self.closure_parent(scope)

        def walk_body() -> None:
            local = {name for name, _ in names} | _bound_names([body], self.data)
            inner = Scope(parent, closure=True, local_names=frozenset(local))
            for name, binding in names:
                inner.bind(name, binding)
            self.complete(self.evaluate(body, inner))

        self.deferred.append(walk_body)

    def comprehension(self, node: tree_sitter.Node, scope: Scope) -> Steps[None]:
        """
        A comprehension runs at once, in a scope of its own; its first
        iterable is evaluated in the enclosing scope.
        """
        inner = Scope(scope)
        self.comprehensions.add(inner)
        first = True
        for clause in node.named_children:
            if clause.type == "for_in_clause":
                if (right := _field(clause, "right")) is not None:
                    yield from self.evaluate(right, scope if first else inner)
                first = False
                for left in _fields(clause, "left"):
                    yield from self.assign(left, NOTHING, inner)
            elif clause.type == "if_clause":
                yield from self.walk(clause, inner)
        if (body := _field(node, "body")) is not None:
            yield from self.evaluate(body, inner)

    def identifier(self, node: tree_sitter.Node, scope: Scope) -> Evaluated:
        name = self.text(node)
        binding = scope.lookup(name)
        if binding is None and self.star_modules:
            symbol = Symbol(name, self.star_modules)
            if self.catalog.declares(symbol):
                binding = symbol
        if isinstance(binding, Symbol):
            return self.named(binding, node)
        if isinstance(binding, Value):
            return Evaluated(None, binding.type, known=binding.known)
        if isinstance(binding, (Module, LocalType, LocalFunction)):
            return Evaluated(binding)
        return NOTHING

    def named(
        self, symbol: Symbol, node: tree_sitter.Node, receiver: SiteValue | None = None
    ) -> Evaluated:
        """
        `node` names the catalog symbol `symbol`, a member of the value
        `receiver` if known; its value is the site's.
        """
        site = None
        if self.catalog.declares(symbol):
            site = self.record(symbol, node, receiver)
        known = None if site is None else SiteValue(site)
        return Evaluated(symbol, self.catalog.field_type(symbol), known=known)

    def chain(self, node: tree_sitter.Node, scope: Scope) -> Steps[Evaluated]:
        """
        Walks a call `f(...)` or attribute `x.name` and the calls and
        attributes it is applied to, as in `a.b().c.d()`. Generated code
        chains them deeper than recursion allows, so the chain is walked in
        a loop, innermost first.
        """
        links: list[tree_sitter.Node] = []
        inner: tree_sitter.Node | None = node
        while inner is not None and inner.type in ("attribute", "call"):
            links.append(inner)
            inner = _field(inner, "object" if inner.type == "attribute" else "function")
        result = NOTHING
        if inner is not None:
            result = yield from self.evaluate(inner, scope)
        for index in reversed(range(len(links))):
            link = links[index]
            if link.type == "call":
                result = yield from self.call(link, result, scope)
            elif (name := _field(link, "attribute")) is not None:
                self.unqualify(result, self.text(name))
                result = self.member(result, self.text(name), link)
            else:
                result = NOTHING
        return result

    def unqualify(self, owner: Evaluated, name: str) -> None:
        """
        Removes the site of a catalog class that only qualifies a member it
        names: a class attribute or enum member (`hpke.KEM.X25519`), or a
        static or class method, called or not (`AESGCM.generate_key(256)`).
        The class is not used as a value, so the member is the only use. The
        class's site is the last one recorded, so no other site refers to it.
        """
        referent = owner.referent
        site = owner.known
        if (
            isinstance(referent, Symbol)
            and isinstance(site, SiteValue)
            and site.site == len(self.sites) - 1
            and self.catalog.is_type(referent)
            and find_member(self.catalog, referent, name, SEPARATOR) is not None
        ):
            self.sites.pop()

    def member(self, owner: Evaluated, name: str, node: tree_sitter.Node) -> Evaluated:
        """The attribute `name` of `owner`, which `node` names."""
        referent = owner.referent
        if isinstance(referent, Module):
            symbol = Symbol(name, referent.paths)
            if self.catalog.declares(symbol) or self.catalog.field_type(symbol):
                return self.named(symbol, node)
            return Evaluated(Module(frozenset(f"{p}.{name}" for p in referent.paths)))
        if isinstance(referent, Symbol) and self.catalog.is_type(referent):
            # A static method, class attribute or enum member.
            return self.catalog_member(referent, name, node)
        if isinstance(referent, LocalType):
            return self.local_member(referent, name, node)
        if isinstance(owner.type, Symbol):
            receiver = owner.known if isinstance(owner.known, SiteValue) else None
            return self.catalog_member(owner.type, name, node, receiver)
        if isinstance(owner.type, LocalType):
            return self.local_member(owner.type, name, node)
        return NOTHING

    def local_member(
        self, owner: LocalType, name: str, node: tree_sitter.Node
    ) -> Evaluated:
        """
        The member `name` of a class of the file: its own methods and fields,
        then those of its bases, breadth-first (Python's order for single
        inheritance).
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

    def catalog_member(
        self,
        owner: Symbol,
        name: str,
        node: tree_sitter.Node,
        receiver: SiteValue | None = None,
    ) -> Evaluated:
        found = find_member(self.catalog, owner, name, SEPARATOR)
        return NOTHING if found is None else self.named(found, node, receiver)

    def call(
        self, node: tree_sitter.Node, callee: Evaluated, scope: Scope
    ) -> Steps[Evaluated]:
        """A call of `callee`, which is walked already."""
        function = _field(node, "function")
        arguments = _field(node, "arguments")
        values = [] if arguments is None else arguments.named_children
        if (
            function is not None
            and function.type == "identifier"
            and scope.lookup(self.text(function)) is None
        ):
            builtin = yield from self.builtin(self.text(function), node, values, scope)
            if builtin is not None:
                return builtin
        referent = callee.referent
        if _single_path(referent) in CASTS and values:
            # `cast(T, x)`: a value of type T.
            cast = yield from self.annotation(values[0], scope)
            rest: list[Evaluated] = []
            for value in values[1:]:
                rest.append((yield from self.evaluate(value, scope)))
            return Evaluated(None, cast, known=rest[0].known if rest else None)
        known = []
        if arguments is not None:
            known = yield from self.arguments(arguments, callee, scope)
        if _single_path(referent) == "importlib.import_module":
            return self.imported(values, top=False)
        if isinstance(referent, Symbol):
            return self.catalog_call(referent, callee.known, known)
        return (yield from self.local_call(referent, values))

    def catalog_call(
        self,
        referent: Symbol,
        callee: Argument | None,
        known: list[Argument | None],
    ) -> Evaluated:
        # A call's (or a construction's) value is the callee's site.
        site = callee if isinstance(callee, SiteValue) else None
        construction = self.catalog.is_type(referent)
        if site is not None:
            self.sites[site.site] = dataclasses.replace(
                self.sites[site.site],
                arguments=tuple(known),
                syntax=Syntax.CALL,
                construction=construction,
            )
        if construction:
            return Evaluated(None, referent, known=site)
        results = self.catalog.returns(referent, self.hints(known))
        if len(results) == 1:
            return Evaluated(None, results[0], known=site)
        return Evaluated(known=site)

    def local_call(
        self, referent: Referent, values: list[tree_sitter.Node]
    ) -> Steps[Evaluated]:
        results: tuple[Type | None, ...] = ()
        if isinstance(referent, LocalType):
            return Evaluated(None, referent)
        elif isinstance(referent, Function) and referent.infer is not None:
            results = ((yield from _nested(referent.infer())),)
        elif isinstance(referent, LocalFunction):
            results = referent.returns
        # A function returns one value; the parts of a tuple are not tracked.
        result = results[0] if len(results) == 1 else None
        if isinstance(referent, Function) and referent.coroutine:
            return Evaluated(None, None, result)
        literal = (
            referent.literal if isinstance(referent, Function) and not values else None
        )
        return Evaluated(None, result, known=literal)

    def arguments(
        self, node: tree_sitter.Node, callee: Evaluated, scope: Scope
    ) -> Steps[list[Argument | None]]:
        """
        Walks a call's arguments and returns their known values by position,
        without trailing unknowns. Keyword arguments count as the position
        of the parameter they name, if the catalog knows the callee's
        parameters; positional arguments after `*args` are unknown.
        """
        if node.type != "argument_list":
            # `f(x for x in y)`.
            yield from self.evaluate(node, scope)
            return []
        values: list[Argument | None] = []
        keywords: dict[str, Argument | None] = {}
        splat = False
        for child in node.named_children:
            if child.type == "keyword_argument":
                name = _field(child, "name")
                value = _field(child, "value")
                known = None
                if value is not None:
                    known = (yield from self.evaluate(value, scope)).known
                if name is not None:
                    keywords[self.text(name)] = known
            elif child.type in ("list_splat", "dictionary_splat"):
                yield from self.walk(child, scope)
                splat = splat or child.type == "list_splat"
            elif child.type != "comment":
                known = (yield from self.evaluate(child, scope)).known
                values.append(None if splat else known)
        referent = callee.referent
        if keywords and isinstance(referent, Symbol):
            names = self.catalog.parameters(referent)
            for name, known in keywords.items():
                if name in names:
                    index = names.index(name)
                    values += [None] * (index + 1 - len(values))
                    values[index] = values[index] or known
        while values and values[-1] is None:
            values.pop()
        return values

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

    def literal(self, node: tree_sitter.Node) -> Literal | None:
        """
        The value of a string or integer literal: strings without `f` or `b`
        prefix, escapes decoded (not `\\N{...}`), concatenated strings joined,
        up to `MAX_LITERAL` characters; decimal, hexadecimal, octal and
        binary integers.
        """
        if node.type == "integer":
            try:
                return Literal(int(self.text(node).replace("_", ""), 0))
            except ValueError:
                return None
        parts = node.named_children if node.type == "concatenated_string" else [node]
        text = ""
        for part in parts:
            value = self.string_value(part)
            if value is None:
                return None
            text += value
        return Literal(text) if len(text) <= MAX_LITERAL else None

    def string_value(self, node: tree_sitter.Node) -> str | None:
        if node.type != "string" or not node.named_children:
            return None
        start = node.named_children[0]
        prefix = self.text(start).rstrip("'\"").lower()
        if "f" in prefix or "b" in prefix:
            return None
        value = ""
        for child in node.named_children[1:-1]:
            if child.type != "string_content":
                return None
            position = child.start_byte
            for escape in child.named_children:
                value += self.decode(self.data[position : escape.start_byte])
                sequence = self.text(escape)
                if "r" in prefix:
                    value += sequence
                elif sequence.startswith("\\N"):
                    return None
                else:
                    value += codecs.decode(sequence.encode("ascii"), "unicode_escape")
                position = escape.end_byte
            value += self.decode(self.data[position : child.end_byte])
        return value

    def builtin(
        self,
        name: str,
        node: tree_sitter.Node,
        arguments: list[tree_sitter.Node],
        scope: Scope,
    ) -> Steps[Evaluated | None]:
        """A call of the built-in function `name`, if the walker knows it."""
        if name == "__import__":
            for argument in arguments:
                yield from self.evaluate(argument, scope)
            return self.imported(arguments, top=True)
        if name == "isinstance" and len(arguments) == 2:
            yield from self.evaluate(arguments[0], scope)
            checked = (yield from self.evaluate(arguments[1], scope)).referent
            if arguments[0].type == "identifier" and (
                isinstance(checked, LocalType)
                or (isinstance(checked, Symbol) and self.catalog.is_type(checked))
            ):
                key = (node.start_byte, node.end_byte)
                check = (self.text(arguments[0]), checked)
                if self.checks.get(key) != check:
                    self.checks[key] = check
                    self.found_narrowings.clear()
            return NOTHING
        if name == "super":
            # `super()` in a method, or `super(C, self)`: the members of the
            # class's bases.
            owner = self.current_class
            for argument in arguments:
                value = yield from self.evaluate(argument, scope)
                if argument is arguments[0]:
                    owner = (
                        value.referent
                        if isinstance(value.referent, LocalType)
                        else None
                    )
            if owner is None:
                return NOTHING
            return Evaluated(None, LocalType("super", embedded=list(owner.embedded)))
        if name == "getattr" and len(arguments) >= 2:
            owner = yield from self.evaluate(arguments[0], scope)
            for argument in arguments[1:]:
                yield from self.evaluate(argument, scope)
            attribute = self.string(arguments[1])
            if attribute is None:
                return NOTHING
            return self.member(owner, attribute, node)
        return None

    def imported(self, arguments: list[tree_sitter.Node], top: bool) -> Evaluated:
        """
        The module that `import_module(name)` or `__import__(name)` (`top`,
        which returns the top-level package) imports, if `name` is a literal.
        """
        if len(arguments) != 1 or (name := self.string(arguments[0])) is None:
            return NOTHING
        return Evaluated(Module(frozenset({name.split(".")[0] if top else name})))

    def string(self, node: tree_sitter.Node) -> str | None:
        """The value of a plain string literal without escapes, e.g. `"md5"`."""
        if node.type != "string" or len(node.named_children) != 3:
            return None
        start, content, _ = node.named_children
        prefix = self.text(start).lower()
        if content.type != "string_content" or content.named_children:
            return None
        if any(letter in prefix for letter in "bf"):
            return None
        return self.text(content)

    # Annotations.

    def annotation(self, node: tree_sitter.Node, scope: Scope) -> Steps[Type | None]:
        """
        Walks a type annotation, recording the catalog types it names, and
        returns the type it gives a value: a catalog type or a class of the
        file, also inside `Optional[...]`, `T | None` and other wrappers that
        hold a value of the type. Unions of types and generic types give no
        type.
        """
        return (yield from _nested(self.annotated(node, scope)))[0]

    def annotated(
        self, node: tree_sitter.Node, scope: Scope
    ) -> Steps[tuple[Type | None, bool]]:
        """The type an annotation gives, and whether it is `None`."""
        while node.type in ("type", "parenthesized_expression") and node.named_children:
            node = node.named_children[0]
        kind = node.type
        if kind == "none":
            return None, True
        if kind == "string":
            return (yield from self.string_annotation(node, scope))
        if kind in ("generic_type", "subscript"):
            return (yield from self.generic(node, scope)), False
        if _is_union(node):
            members: list[tree_sitter.Node] = []
            pending = [node]
            while pending:
                current = pending.pop()
                if current.type == "type" and current.named_children:
                    pending.append(current.named_children[0])
                elif _is_union(current):
                    pending.extend(reversed(current.named_children))
                else:
                    members.append(current)
            return (yield from self.union(members, scope)), False
        if kind in ("list", "tuple"):
            # `Callable[[A, B], C]`.
            for child in node.named_children:
                yield from _nested(self.annotated(child, scope))
            return None, False
        referent = (yield from self.evaluate(node, scope)).referent
        if isinstance(referent, LocalType):
            return referent, False
        if isinstance(referent, Symbol) and self.catalog.is_type(referent):
            return referent, False
        return None, False

    def generic(self, node: tree_sitter.Node, scope: Scope) -> Steps[Type | None]:
        """`Optional[T]`, `list[T]`, `typing.Union[A, B]` and the like."""
        if node.type == "generic_type":
            head = _field(node, "type")
            parameters = _field(node, "type_parameters")
            arguments = parameters.named_children if parameters else []
        else:
            head = _field(node, "value")
            arguments = _fields(node, "subscript")
        name = None
        if head is not None:
            name = yield from self.typing_name(head, scope)
        if name == "Literal":
            return None
        if name == "Union":
            return (yield from self.union(arguments, scope))
        if name == "Annotated":
            # The metadata after the type is not a type.
            for argument in arguments[1:]:
                yield from self.evaluate(argument, scope)
            arguments = arguments[:1]
        types: list[Type | None] = []
        for argument in arguments:
            types.append((yield from self.annotation(argument, scope)))
        return types[0] if name in TRANSPARENT and types else None

    def union(
        self, members: list[tree_sitter.Node], scope: Scope
    ) -> Steps[Type | None]:
        """The type a union of `members` gives: the one that is not `None`."""
        types: list[Type | None] = []
        for member in members:
            member_type, none = yield from _nested(self.annotated(member, scope))
            if not none:
                types.append(member_type)
        return types[0] if len(types) == 1 else None

    def typing_name(self, head: tree_sitter.Node, scope: Scope) -> Steps[str | None]:
        """
        The name of the generic type `head` from `typing`, `typing_extensions`
        or the built-ins (`list`), if it is one. Records the catalog type it
        names otherwise.
        """
        if head.type == "identifier" and scope.lookup(self.text(head)) is None:
            return self.text(head)
        path = _single_path((yield from self.evaluate(head, scope)).referent)
        module, _, name = (path or "").rpartition(".")
        return name if module in TYPING else None

    def string_annotation(
        self, node: tree_sitter.Node, scope: Scope
    ) -> Steps[tuple[Type | None, bool]]:
        """
        An annotation written as a string, `"rsa.RSAPrivateKey"`: parsed on
        its own, with its sites at their places in the file.
        """
        children = node.named_children
        content = children[1] if len(children) == 3 else None
        prefix = self.text(children[0]).lower() if children else ""
        if (
            content is None
            or content.type != "string_content"
            or content.named_children
            or any(letter in prefix for letter in "bf")
        ):
            yield from self.walk(node, scope)
            return None, False
        line_start = self.data.rfind(b"\n", 0, content.start_byte) + 1
        column = content.start_byte - line_start
        code = self.data[content.start_byte : content.end_byte]
        buffer = b" " * (column - 1) + b"(" + code + b")"
        tree = self.grammar.parse(buffer)
        expressions = tree.root_node.named_children
        if tree.root_node.has_error or len(expressions) != 1:
            return None, False
        saved = self.data, self.offset, self._newlines
        shift, rows = self.offset
        self.offset = (shift + line_start, rows + self.row(line_start))
        self.data = buffer
        self._newlines = None
        try:
            return (yield from _nested(self.annotated(expressions[0], scope)))
        finally:
            self.data, self.offset, self._newlines = saved

    def row(self, offset: int) -> int:
        """The line of a byte offset in the code being walked, counting from 0."""
        if self._newlines is None:
            self._newlines = [m.start() for m in re.finditer(b"\n", self.data)]
        return bisect.bisect_left(self._newlines, offset)

    def record(
        self, symbol: Symbol, node: tree_sitter.Node, receiver: SiteValue | None = None
    ) -> int | None:
        """
        Records a site at `node`, a member of the value `receiver` if known,
        unless in a dry run; returns its index.
        """
        if not self.recording:
            return None
        self.sites.append(
            UsageSite(
                syntax=Syntax.REFERENCE,
                target=symbol,
                text=self.text(node),
                location=Location.from_node(
                    self.file, self.file_data, node, self.offset
                ),
                receiver=receiver,
            )
        )
        return len(self.sites) - 1


def _chain(node: tree_sitter.Node) -> list[tree_sitter.Node]:
    """The operators of a chain such as `a and b and c`, outermost first."""
    links: list[tree_sitter.Node] = []
    current: tree_sitter.Node | None = node
    while current is not None and current.type == node.type:
        links.append(current)
        current = _field(current, "left")
    return links


def _is_union(node: tree_sitter.Node) -> bool:
    """Whether an annotation is a union written `A | B`."""
    if node.type == "union_type":
        return True
    operator = _field(node, "operator") if node.type == "binary_operator" else None
    return operator is not None and operator.type == "|"


def _parameter_name(node: tree_sitter.Node) -> tree_sitter.Node | None:
    """The name a parameter binds: `a` in `a`, `a: T = v`, `*a` and `**a: T`."""
    while node.type != "identifier":
        name = _field(node, "name")
        if name is not None:
            node = name
            continue
        children = [
            child
            for child in node.named_children
            if child.type
            in ("identifier", "list_splat_pattern", "dictionary_splat_pattern")
        ]
        if not children:
            return None
        node = children[0]
    return node


def _walk_scope(nodes: list[tree_sitter.Node]) -> Iterator[tree_sitter.Node]:
    """
    The nodes under `nodes` that run in their scope: not those of nested
    functions, lambdas and classes, apart from a function's or class's name.
    """
    pending = list(reversed(nodes))
    while pending:
        node = pending.pop()
        yield node
        if node.type in FUNCTIONS:
            if (name := _field(node, "name")) is not None:
                yield name
            continue
        pending.extend(reversed(node.named_children))


def _bound_names(nodes: list[tree_sitter.Node], data: bytes) -> set[str]:
    """
    The names that `nodes` bind in their scope: assignment, loop, `with`,
    `except` and `case` targets, imports, functions and classes, `del` and
    `:=` targets (also inside comprehensions, which bind nothing else in
    it).
    """
    names: set[str] = set()

    def targets(node: tree_sitter.Node | None) -> None:
        pending = [] if node is None else [node]
        while pending:
            current = pending.pop()
            if current.type == "identifier":
                names.add(node_text(data, current))
            elif current.type in PATTERNS or current.type == "as_pattern_target":
                pending.extend(current.named_children)

    comprehension_depth: list[tree_sitter.Node] = []
    for node in _walk_scope(nodes):
        kind = node.type
        while comprehension_depth and not _within(node, comprehension_depth[-1]):
            comprehension_depth.pop()
        if kind in COMPREHENSIONS:
            comprehension_depth.append(node)
        if kind == "named_expression":
            targets(_field(node, "name"))
        if comprehension_depth:
            continue
        if kind in FUNCTIONS:
            targets(_field(node, "name"))
        elif kind in ("assignment", "augmented_assignment", "for_statement"):
            targets(_field(node, "left"))
        elif kind == "as_pattern":
            targets(_field(node, "alias"))
        elif kind == "delete_statement":
            for child in node.named_children:
                targets(child)
        elif kind == "import_statement":
            for name in _fields(node, "name"):
                if name.type == "aliased_import":
                    targets(_field(name, "alias"))
                else:
                    names.add(node_text(data, name).split(".")[0])
        elif kind == "import_from_statement":
            for name in _fields(node, "name"):
                alias = _field(name, "alias") if name.type == "aliased_import" else None
                names.add(node_text(data, alias or name))
        elif kind == "case_pattern":
            names.update(_captures(node, data))
    return names


def _related(
    local: LocalType, neighbours: Callable[[LocalType], Sequence[Type]]
) -> list[LocalType]:
    """
    The classes of the file reached from `local` through `neighbours` (its
    bases or its subclasses), transitively, without `local` itself.
    """
    found: list[LocalType] = []
    pending = [local]
    while pending:
        for other in neighbours(pending.pop()):
            if (
                isinstance(other, LocalType)
                and other is not local
                and other not in found
            ):
                found.append(other)
                pending.append(other)
    return found


def _within(node: tree_sitter.Node, ancestor: tree_sitter.Node) -> bool:
    return ancestor.start_byte <= node.start_byte and node.end_byte <= ancestor.end_byte


def _captures(pattern: tree_sitter.Node, data: bytes) -> set[str]:
    """The names a `case` pattern binds."""
    names: set[str] = set()
    pending = [pattern]
    while pending:
        node = pending.pop()
        children = node.named_children
        if node.type in ("class_pattern", "keyword_pattern") and children:
            # A class pattern's class and a keyword pattern's attribute name
            # are not bound.
            children = children[1:]
        elif node.type == "dotted_name":
            # A value pattern (`Color.RED`) unless it is a single name.
            if len(children) == 1 and node_text(data, children[0]) != "_":
                names.add(node_text(data, children[0]))
            continue
        elif node.type == "identifier":
            names.add(node_text(data, node))
            continue
        pending.extend(children)
    return names


def _first_declarations(
    nodes: list[tree_sitter.Node], kinds: set[str], data: bytes, nested: bool = True
) -> dict[str, int]:
    """
    The names that statements of `kinds` (`global_statement`,
    `nonlocal_statement`) under `nodes` declare, with the position of the
    first declaration; only those in the scope of `nodes` unless `nested`.
    """
    first: dict[str, int] = {}
    pending = list(nodes)
    while pending:
        node = pending.pop()
        if node.type in kinds:
            for child in node.named_children:
                if child.type == "identifier":
                    name = node_text(data, child)
                    first[name] = min(first.get(name, node.start_byte), node.start_byte)
        elif nested or node.type not in FUNCTIONS:
            pending.extend(node.named_children)
    return first
