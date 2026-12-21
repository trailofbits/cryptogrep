"""The C/C++ walker: which references in a file are uses of catalog symbols."""

from __future__ import annotations

import bisect
import dataclasses
import re
from collections.abc import Generator
from dataclasses import dataclass

import tree_sitter

from cryptogrep.treesitter import (
    Captures,
    Grammar,
    Statement,
    node_text,
    unparenthesized,
)

from ...catalog import Catalog
from ...model import (
    MAX_ITEMS,
    MAX_LITERAL,
    Argument,
    ArrayValue,
    Literal,
    Location,
    SiteValue,
    SourceFile,
    Symbol,
    Syntax,
    UsageSite,
)
from ...plugin import Parsed
from ...scopes import (
    JumpGraph,
    JumpPaths,
    LocalFunction,
    LocalType,
    Namespace,
    Scope,
    Type,
    Value,
    arithmetic,
    find_member,
    names_between,
)
from .branches import Spans
from .literals import c_int, c_string
from .names import (
    POINTER_FACTORIES,
    SMART_POINTERS,
    declared_name,
    function_name,
    inner,
    qualified_name,
    returns_directly,
    template_argument,
)

# Nodes that open a block scope.
SCOPES = frozenset(
    {
        "compound_statement",
        "for_statement",
        "for_range_loop",
        "while_statement",
        "do_statement",
        "switch_statement",
        "catch_clause",
        "lambda_expression",
    }
)
# Operator chains that generated code nests thousands deep.
CHAINS = frozenset({"binary_expression", "comma_expression"})
# Children of preprocessor nodes that are not code: the macro tested by
# `#ifdef`, the condition of `#if` (testing whether a library has an API is
# not a use of it), and what `#define`, `#include` and other directives say.
PREPROCESSOR_TESTS = {
    "preproc_if": ("condition",),
    "preproc_elif": ("condition",),
    "preproc_ifdef": ("name",),
    "preproc_elifdef": ("name",),
}
SKIPPED = frozenset(
    {
        "preproc_include",
        "preproc_call",
        "comment",
        "string_literal",
        "raw_string_literal",
        "char_literal",
        "number_literal",
        "system_lib_string",
        "field_identifier",
        "statement_identifier",
        "primitive_type",
        "sized_type_specifier",
    }
)


@dataclass(frozen=True)
class Call:
    """
    A C++ call that a local is passed to by name, or whose object it is
    (`object`): it can change the local unless it calls a catalog function
    or method. `function` is the called function's name, by components
    (empty if the callee is not a name), `member` the method of a member
    call `owner.member(...)` or `owner->member(...)`.
    """

    function: tuple[str, ...] = ()
    absolute: bool = False
    owner: str | None = None
    member: str | None = None
    arrow: bool = False
    object: bool = False


@dataclass(eq=False)
class Pointer(LocalType):
    """
    A smart pointer: `->` and `*` reach the pointee, `.get()` and
    `.release()` return it; its other members are unknown.
    """

    pointee: Type | None = None


# Casts whose result has the type of their template argument.
CASTS = frozenset({"static_cast", "dynamic_cast", "reinterpret_cast", "const_cast"})

# Members of a smart pointer that do not change it.
POINTER_READS = frozenset({"get"})
# The evaluation of an expression: yields subexpressions, receives their
# types and returns the expression's type (`Walker.evaluate`).
Expression = Generator[tree_sitter.Node, Type | None, Type | None]
# A node's identity within one syntax tree.
NodeKey = tuple[int, int, str]
# The names assigned in a function and the calls that may change each.
Changes = tuple[frozenset[str] | None, dict[str, list[Call]]]
# A feature test in a macro body, with line continuations.
FEATURE_TEST = re.compile(
    rb"\bdefined(?:\s|\\\r?\n)*(?:\((?:\s|\\\r?\n)*\w+(?:\s|\\\r?\n)*\)|\w+)"
)
# Parameter "types" that show a declaration is a construction misparsed as
# a function declaration: `T x(a, true, new U())`.
NOT_TYPES = frozenset({"new", "true", "false", "nullptr", "this", "NULL"})


@dataclass(frozen=True)
class Local(Value):
    """The declared spelling determines how later integer assignments convert."""

    spelling: str = ""


def _direct(target: tree_sitter.Node) -> bool:
    """Only standalone writes have an unconditional evaluation order."""
    assignment = target.parent
    if (
        not assignment
        or assignment.type != "assignment_expression"
        or target.type != "identifier"
    ):
        return False
    current = assignment.parent
    if not current or current.type != "expression_statement":
        return False
    while current and current.type != "function_definition":
        if current.type in (
            "lambda_expression",
            "switch_statement",
            "try_statement",
            "case_statement",
        ):
            return False
        current = current.parent
    return True


LOOPS = {"for_statement", "for_range_loop", "while_statement", "do_statement"}
EXITS = {
    "return_statement",
    "co_return_statement",
    "throw_statement",
    "goto_statement",
    "break_statement",
    "continue_statement",
}


def has_test(node: tree_sitter.Node) -> bool:
    return (
        node.type != "for_statement"
        or node.child_by_field_name("condition") is not None
    )


@dataclass
class Arm:
    scope: Scope
    live: bool

    control: Control | None = None
    stopped: bool = False

    def child(self, scope: Scope) -> Arm:
        return Arm(scope, self.live, self.control)

    def stop(self) -> None:
        self.stopped = self.live
        self.live = False

    def resume(self) -> None:
        # Only isolate unreachable statements if there are any to visit.
        if self.stopped:
            self.scope = self.scope.fork()
            self.stopped = False


@dataclass
class Control:
    entry: Arm
    ends: list[Arm]
    continues: list[Arm] | None


Visit = tuple[tree_sitter.Node, Arm]


@dataclass
class Finish:
    scope: Scope
    parent: Arm
    arms: list[Arm]

    def complete(self) -> None:
        ends = []
        for arm in self.arms:
            if arm.live:
                path = arm.scope.enclosing(self.scope)
                if path is not None:
                    ends.append(path)
        if ends:
            if len(ends) != 1 or ends[0] is not self.scope:
                self.scope.join(ends)
            self.parent.live = True
        else:
            self.parent.stop()


class Walker:
    """
    Walks one C or C++ file in source order and records a usage site for
    each reference to a catalog symbol: an identifier in an expression that
    is not bound in a block, parameter or class scope and whose name the
    catalog declares under the file's included headers is a site, called or
    not (`sk_X509_pop_free(chain, X509_free)` reports both). Function
    declarations do not shadow catalog names: in C, a function with a
    library function's name is that function. A function that the file
    defines does, in the `#if` branch that holds the definition or else in
    the whole file: it is the file's own (a replacement for one a newer
    release of the library removed). In C++, which overloads names, only a
    definition with C linkage does.

    The walker tracks the types of values, so that method calls, fields and
    constructions on values of catalog types are sites: from declarations,
    `auto`, catalog result types, `new`, smart pointers, `this` and the
    members of classes declared in the file. A method of a value whose
    type is unknown is not reported.
    """

    def __init__(
        self,
        file: SourceFile,
        parsed: Parsed,
        catalog: Catalog,
        modules: frozenset[str],
        *,
        parser: Grammar,
        declared: dict[str, bool] | None = None,
        only: Spans | None = None,
        skip: Spans | None = None,
    ) -> None:
        self.file = file
        # The parts of the file that copies with one branch of each `#if`
        # parse differently (see `branches.changed`): a copy walks only the
        # bodies of the functions there, `only`, and the file itself does
        # not walk them, `skip`, so that what it misparsed there does not
        # change the rest.
        self.only = only
        self.skip = skip
        self.data = parsed.data
        self.grammar = parsed.grammar
        self.parser = parser
        self.catalog = catalog
        self.modules = modules
        self.sites: list[UsageSite] = []
        # The functions the file defines, with the byte spans where each
        # hides the library's name (see `hoist`).
        self.own_functions: dict[str, list[tuple[int, int]]] = {}
        # The file's contents, and where `data` starts in them: a walker
        # over a part of the file that was parsed again (`reparse`) records
        # sites at their places in the file.
        self.file_data = parsed.data
        self.offset = (0, 0)
        self._newlines: list[int] | None = None
        # The full name of the namespace each scope opens, and the
        # namespaces that `using namespace` names in each scope.
        self.namespaces: dict[Scope, str] = {}
        self.directives: dict[object, list[str]] = {}
        # The classes declared in the file, by full name.
        self.classes: dict[str, LocalType] = {}
        # Whether the catalog declares a name under `modules`, by name; it
        # can be shared by walkers with the same catalog and modules.
        self._declared: dict[str, bool] = {} if declared is None else declared
        # The site whose value each expression of this walker's tree is.
        self.produced: dict[NodeKey, SiteValue] = {}
        # Where names are assigned in the file, by position; macros that
        # are defined more than once or undefined.
        self.assigned: list[tuple[int, str]] = []
        self.direct: list[tuple[int, str]] = []
        self.jumps = JumpPaths()
        self.reentered: set[int] = set()
        self.flow: list[int] = []
        self.constants: dict[tuple[object, str], Value] = {}
        self.redefined: frozenset[str] = frozenset()
        # Where names are passed to C++ calls or are their objects, by
        # position.
        self.calls: list[tuple[int, str, Call]] = []
        # The names that are assigned in the function being walked (None
        # outside functions): locals with these names have no known value;
        # and the calls in it that may change each name.
        self.unstable: frozenset[str] | None = None
        self.changing: dict[str, list[Call]] = {}

    def label_key(self, label: tree_sitter.Node) -> tuple[int, str]:
        owner = label.parent
        while owner and owner.type not in (
            "function_definition",
            "lambda_expression",
            "method_definition",
        ):
            owner = owner.parent
        return (owner.start_byte if owner else -1, self.text(label))

    def text(self, node: tree_sitter.Node) -> str:
        return node_text(self.data, node)

    def translation_unit(
        self, root: tree_sitter.Node, captures: list[Captures]
    ) -> None:
        """Walks the file; `captures` are the matches of the plugin's query."""
        self.file_scope = Scope()
        jumps = []
        destinations = {}
        for capture in captures:
            for label in capture.get("jump", []):
                self.flow.append(label.start_byte)
                jumps.append((self.label_key(label), label.start_byte))
            for label in capture.get("destination", []):
                self.flow.append(label.start_byte)
                key = self.label_key(label)
                destinations[key] = label
                self.jumps.labels[key] = label.start_byte
            self.flow.extend(node.start_byte for node in capture.get("exit", []))
        self.flow.sort()
        self.jumps.index(jumps)
        for key, source in jumps:
            if destination := destinations.get(key):
                self.index_loops(key[0], source, destination)
        self.find_changes(captures)
        self.hoist(root)
        self.walk(root, self.file_scope)

    def index_loops(self, owner: int, source: int, label: tree_sitter.Node) -> None:
        """A jump into the body can reach its header on a later iteration."""
        current = label.parent
        while current and current.start_byte > owner:
            if (
                current.type in LOOPS
                and not current.start_byte <= source < current.end_byte
            ):
                self.reentered.add(current.start_byte)
                self.jumps.graph_owners.add(owner)
            current = current.parent

    def hoist(self, root: tree_sitter.Node) -> None:
        """
        Records the functions that the file defines at the top level, also
        in `extern "C"` blocks and `#if` branches, with the part of the file
        where each hides the library's name: the `#if` branch that holds
        the definition, or the whole file. Code in that branch is always
        compiled with the definition, also before it; elsewhere the
        function may be the library's (a replacement for builds with an
        older release). C++ overloads names, so there only a function with
        C linkage (`extern "C"`) hides the library's.
        """
        c_linkage = self.grammar != "cpp"
        pending = [(root, (root.start_byte, root.end_byte), c_linkage)]
        while pending:
            node, span, linked = pending.pop()
            if node.type in ("translation_unit", "declaration_list"):
                pending.extend((child, span, linked) for child in node.named_children)
            elif node.type == "linkage_specification":
                value = node.child_by_field_name("value")
                body = node.child_by_field_name("body")
                if body is not None:
                    c = value is not None and self.text(value) == '"C"'
                    pending.append((body, span, linked or c))
            elif node.type in PREPROCESSOR_TESTS or node.type == "preproc_else":
                alternative = node.child_by_field_name("alternative")
                end = node.end_byte if alternative is None else alternative.start_byte
                children = (
                    node.named_children
                    if node.type == "preproc_else"
                    else branches(node)
                )
                for child in children:
                    if child == alternative:
                        pending.append((child, span, linked))
                    else:
                        pending.append((child, (node.start_byte, end), linked))
            elif node.type == "function_definition" and linked:
                name = function_name(node.child_by_field_name("declarator"))
                if name is not None and name.type == "identifier":
                    self.own_functions.setdefault(self.text(name), []).append(span)

    def find_changes(self, captures: list[Captures]) -> None:
        """
        Records where names may be changed: assigned (`assigned` captures),
        passed to a function-like macro of the file, or, in C++, passed to
        a call or the object of a member call; and which macros are defined
        more than once or undefined.
        """
        macros: dict[str, int] = {}
        function_macros: set[str] = set()
        redefined: set[str] = set()
        calls: list[tree_sitter.Node] = []
        for capture in captures:
            for node in capture.get("assigned", []):
                if (name := self.changed_name(node)) is not None:
                    writes = self.direct if _direct(node) else self.assigned
                    writes.append((node.start_byte, name))
            for node in capture.get("macro", []):
                name = self.text(node)
                macros[name] = macros.get(name, 0) + 1
                if macros[name] > 1:
                    redefined.add(name)
            for node in capture.get("function_macro", []):
                function_macros.add(self.text(node))
            calls.extend(capture.get("call", []))
            if "directive" in capture and "argument" in capture:
                if self.text(capture["directive"][0]) == "#undef":
                    redefined.add(self.text(capture["argument"][0]).strip())
        # In C, only a macro can change a name passed to it.
        cpp = self.grammar == "cpp"
        for node in calls if cpp or function_macros else []:
            callee = node.child_by_field_name("function")
            arguments = node.child_by_field_name("arguments")
            if callee is None or arguments is None:
                continue
            macro = callee.type == "identifier" and self.text(callee) in function_macros
            if not macro and (not cpp or self.cast_argument(node) is not None):
                continue
            call = None if macro else self.call_of(callee)
            for argument in arguments.named_children:
                if (name := self.changed_name(argument)) is None:
                    continue
                if call is None:
                    self.assigned.append((argument.start_byte, name))
                else:
                    self.calls.append((argument.start_byte, name, call))
            owner = callee.child_by_field_name("argument")
            if call is not None and call.member is not None and owner is not None:
                if (name := self.changed_name(owner)) is not None:
                    object_call = dataclasses.replace(call, object=True)
                    self.calls.append((owner.start_byte, name, object_call))
        self.direct.sort()
        self.assigned.sort()
        self.calls.sort(key=lambda call: call[:2])
        self.redefined = frozenset(redefined)

    def changed_name(self, node: tree_sitter.Node) -> str | None:
        """
        The name an expression that is changed denotes, also in
        parentheses or cast: `x`, `(x)`, `(int &)x`, `static_cast<int &>(x)`.
        In `T &r(x)`, tree-sitter takes `x` for a type.
        """
        while True:
            if node.type == "parenthesized_expression" and node.named_child_count:
                node = node.named_children[0]
            elif node.type == "cast_expression" and (
                value := node.child_by_field_name("value")
            ):
                node = value
            elif (cast := self.cast_argument(node)) is not None:
                node = cast
            else:
                break
        if node.type in ("identifier", "type_identifier"):
            return self.text(node)
        return None

    def cast_argument(self, node: tree_sitter.Node) -> tree_sitter.Node | None:
        """The argument of a C++ cast `static_cast<T>(x)`."""
        function = node.child_by_field_name("function")
        arguments = node.child_by_field_name("arguments")
        if (
            node.type != "call_expression"
            or function is None
            or function.type != "template_function"
            or arguments is None
            or arguments.named_child_count != 1
            or qualified_name(self.data, function) not in CASTS
        ):
            return None
        return arguments.named_children[0]

    def call_of(self, callee: tree_sitter.Node) -> Call:
        """What a C++ call with the function expression `callee` calls."""
        if callee.type == "field_expression":
            owner = callee.child_by_field_name("argument")
            field = callee.child_by_field_name("field")
            return Call(
                owner=None if owner is None else self.changed_name(owner),
                member="" if field is None else self.text(field),
                arrow=self.arrow(callee),
            )
        name = callee
        if name.type == "template_function":
            name = name.child_by_field_name("name") or name
        if name.type == "qualified_identifier":
            parts = qualified_name(self.data, name).split("::")
            absolute = name.child_by_field_name("scope") is None
            return Call(tuple(parts), absolute)
        if name.type == "identifier":
            return Call((self.text(name),))
        return Call()

    def direct_in(self, node: tree_sitter.Node) -> frozenset[str]:
        return names_between(self.direct, node.start_byte, node.end_byte)

    def assigned_in(self, node: tree_sitter.Node) -> frozenset[str]:
        """The names assigned anywhere in `node`, nested lambdas included."""
        return names_between(self.assigned, node.start_byte, node.end_byte)

    def calls_in(self, node: tree_sitter.Node) -> dict[str, list[Call]]:
        """The calls anywhere in `node` that may change each name."""
        start = bisect.bisect_left(self.calls, node.start_byte, key=_position)
        end = bisect.bisect_left(self.calls, node.end_byte, key=_position)
        found: dict[str, list[Call]] = {}
        for _, name, call in self.calls[start:end]:
            found.setdefault(name, []).append(call)
        return found

    def enter(self, body: tree_sitter.Node) -> Changes:
        """
        Starts walking the body of a function or lambda: returns what
        `leave` restores.
        """
        outer = self.unstable, self.changing
        self.unstable = (self.unstable or frozenset()) | self.assigned_in(body)
        if self.calls:
            changing = dict(self.changing)
            for name, calls in self.calls_in(body).items():
                changing[name] = changing.get(name, []) + calls
            self.changing = changing
        return outer

    def leave(self, outer: Changes) -> None:
        self.unstable, self.changing = outer

    def reparse(
        self, start: int, end: int, code: bytes | None = None
    ) -> tuple[Walker, tree_sitter.Node]:
        """
        Parses `data[start:end]`, or `code` of the same length in its
        place, on its own, as a statement, and returns a walker over it
        that records sites with this walker, at their places in the file,
        and the syntax tree.
        """
        line_start = self.data.rfind(b"\n", 0, start) + 1
        column = start - line_start
        if code is None:
            code = self.data[start:end]
        buffer = b" " * column + code + b";"
        tree = self.parser.parse(buffer)
        walker = Walker(
            self.file,
            Parsed(buffer, tree, self.grammar),
            self.catalog,
            self.modules,
            parser=self.parser,
            declared=self._declared,
        )
        walker.sites = self.sites
        walker.file_scope = self.file_scope
        walker.namespaces = self.namespaces
        walker.directives = self.directives
        walker.classes = self.classes
        walker.own_functions = self.own_functions
        walker.file_data = self.file_data
        walker.redefined = self.redefined
        walker.unstable = self.unstable
        walker.changing = self.changing
        shift, rows = self.offset
        walker.offset = (shift + line_start, rows + self.row(start))
        return walker, tree.root_node

    def row(self, offset: int) -> int:
        """The line of a byte offset in `data`, counting from 0."""
        if self._newlines is None:
            self._newlines = [m.start() for m in re.finditer(b"\n", self.data)]
        return bisect.bisect_left(self._newlines, offset)

    # Statements and declarations.

    def jump_graph(self, body: tree_sitter.Node) -> JumpGraph:
        """Index statements in this function without entering nested functions."""
        graph = JumpGraph()
        graph.edge(-1, body.start_byte)
        pending = [Statement(body)]
        while pending:
            step = pending.pop()
            node = step.node
            graph.advance(node.start_byte)
            if node.type in SCOPES or node.type == "if_statement":
                graph.block(node.end_byte)
            if node != body and node.type in FLOW_BOUNDARIES:
                graph.prefix = False
            pending.extend(self.successors(graph, step))
        graph.prepare()
        return graph

    def successors(self, graph: JumpGraph, step: Statement) -> list[Statement]:
        node = step.node
        kind = node.type
        if kind in EXITS:
            self.exit_edge(graph, step)
            return []
        if kind == "if_statement":
            if condition := node.child_by_field_name("condition"):
                self.index_condition(graph, condition, node.start_byte)
            return step.alternatives(
                graph,
                [
                    node.child_by_field_name("consequence"),
                    node.child_by_field_name("alternative"),
                ],
            )
        if kind in LOOPS or kind == "switch_statement":
            return self.control_edges(graph, step)
        if kind == "try_statement":
            return step.alternatives(graph, [*node.named_children])
        if kind in CONTAINERS:
            return self.sequence_edges(graph, step)
        self.index_write(graph, node)
        graph.edge(node.start_byte, step.after)
        return []

    def exit_edge(self, graph: JumpGraph, step: Statement) -> None:
        node = step.node
        if node.type == "goto_statement":
            label = node.child_by_field_name("label")
            if (
                label
                and (dst := self.jumps.labels.get(self.label_key(label))) is not None
            ):
                graph.jump(node.start_byte, dst)
        elif node.type == "break_statement":
            graph.edge(node.start_byte, step.stop)
        elif node.type == "continue_statement":
            graph.edge(node.start_byte, step.again)

    def sequence_edges(self, graph: JumpGraph, step: Statement) -> list[Statement]:
        node = step.node
        children = [child for child in node.named_children if child.type in STATEMENTS]
        if node.type in PREPROCESSOR_TESTS:
            alternative = node.child_by_field_name("alternative")
            if alternative:
                children.remove(alternative)
                graph.edge(node.start_byte, alternative.start_byte)
                return [
                    dataclasses.replace(step, node=alternative),
                    *step.sequence(graph, children),
                ]
            graph.edge(node.start_byte, step.after)
        return step.sequence(graph, children)

    def control_edges(self, graph: JumpGraph, step: Statement) -> list[Statement]:
        node = step.node
        pos = node.start_byte
        if has_test(node):
            graph.edge(pos, step.after)
        body = node.child_by_field_name("body")
        for part in node.named_children:
            if part != body:
                self.index_condition(graph, part, pos)
        if not body:
            return []
        if node.type == "switch_statement":
            for case in body.named_children:
                if case.type == "case_statement":
                    graph.edge(pos, case.start_byte)
        return [step.body(graph, body, loop=node.type in LOOPS)]

    def index_write(self, graph: JumpGraph, node: tree_sitter.Node) -> None:
        pos = node.start_byte
        if node.type == "declaration":
            self.index_declaration(graph, node, pos)
        elif node.type == "expression_statement":
            start = bisect.bisect_left(self.direct, (pos, ""))
            end = bisect.bisect_left(self.direct, (node.end_byte, ""))
            for offset, name in self.direct[start:end]:
                graph.write(pos, name, offset)

    def index_condition(
        self, graph: JumpGraph, node: tree_sitter.Node, pos: int
    ) -> None:
        pending = [node]
        while pending:
            part = pending.pop()
            if part.type == "declaration":
                self.index_declaration(graph, part, pos)
            elif part.type in ("condition_clause", "init_statement"):
                pending.extend(reversed(part.named_children))
            else:
                for name in self.direct_in(part):
                    graph.write(pos, name, None)

    def index_declaration(
        self, graph: JumpGraph, node: tree_sitter.Node, pos: int
    ) -> None:
        for declarator in node.children_by_field_name("declarator"):
            if name := declared_name(declarator):
                graph.declare(pos, self.text(name), name.start_byte)

    def walk(self, node: tree_sitter.Node, scope: Scope) -> None:
        self.sequence([node], scope)

    def body(
        self, owner: tree_sitter.Node, body: tree_sitter.Node, scope: Scope
    ) -> None:
        previous = self.jumps.graph
        self.jumps.graph = (
            self.jump_graph(body)
            if owner.start_byte in self.jumps.graph_owners
            else None
        )
        self.sequence(body.named_children, scope)
        self.jumps.graph = previous

    def sequence(self, nodes: list[tree_sitter.Node], scope: Scope) -> None:
        """Share a live path between siblings, finishing nested arms on the stack."""
        root = Arm(scope, True)
        pending: list[Visit | Finish] = [(node, root) for node in reversed(nodes)]
        while pending:
            item = pending.pop()
            if isinstance(item, Finish):
                item.complete()
                continue
            node, arm = item
            if node.type in SKIPPED:
                continue
            if self.skip is not None and self.skip.holds(
                node.start_byte, node.end_byte
            ):
                continue
            arm.resume()
            self.visit(node, arm, pending)

    def visit(
        self, node: tree_sitter.Node, arm: Arm, pending: list[Visit | Finish]
    ) -> None:
        if node.type == "if_statement" and self.affects_flow(node):
            self.branch(node, arm, pending)
        elif node.type == "compound_statement":
            block = arm.child(arm.scope.block())
            pending.append(Finish(arm.scope, arm, [block]))
            pending.extend((child, block) for child in reversed(node.named_children))
        elif node.type == "labeled_statement":
            if label := node.child_by_field_name("label"):
                arm.live = self.jumps.arrive(
                    self.label_key(label),
                    arm.scope,
                    fallthrough=arm.live,
                    skipped=self.skipped,
                )
            pending.extend((child, arm) for child in reversed(node.named_children))
        elif node.type in EXITS:
            self.exit_statement(node, arm)
        else:
            self.children(node, arm, pending)

    def children(
        self, node: tree_sitter.Node, arm: Arm, pending: list[Visit | Finish]
    ) -> None:
        if node.type in PREPROCESSOR_TESTS and self.affects_flow(node):
            self.compilation(node, arm, pending)
            return
        if node.type in LOOPS or node.type == "switch_statement":
            self.control(node, arm, pending)
            return
        if node.type == "case_statement" and arm.control:
            entry = arm.control.entry
            if entry.live:
                paths = [entry.scope, arm.scope] if arm.live else [entry.scope]
                arm.live = arm.scope.join_incoming(paths, skipped=self.skipped)
        if node.type == "try_statement":
            self.try_statement(node, arm, pending)
            return
        parts = self.statement(node, arm.scope)
        for child, scope in reversed(parts):
            if node.type == "catch_clause":
                arm.scope = scope
            inner = arm if scope is arm.scope else arm.child(scope)
            pending.append((child, inner))

    def compilation(
        self, node: tree_sitter.Node, parent: Arm, pending: list[Visit | Finish]
    ) -> None:
        """A missing #else preserves the input when no test succeeds."""
        yes = parent.child(parent.scope.fork())
        no = parent.child(parent.scope)
        alternative = node.child_by_field_name("alternative")
        pending.append(Finish(parent.scope, parent, [yes, no]))
        for child in reversed(branches(node)):
            pending.append((child, no if child == alternative else yes))

    def control(
        self, node: tree_sitter.Node, parent: Arm, pending: list[Visit | Finish]
    ) -> None:
        """Keep a distinct destination for each loop or switch's breaks."""
        if node.type == "switch_statement":
            self.switch_statement(node, parent, pending)
            return
        scope = parent.scope
        if node.start_byte in self.reentered:
            self.loop_header(node, parent)
        scope.invalidate(self.direct_in(node))
        entry = parent.child(scope)
        ends: list[Arm] = []
        tested = has_test(node)
        if tested and node.type != "do_statement":
            ends.append(entry)
        continues = ends if tested else None
        inner = Arm(scope.fork().block(), parent.live, Control(entry, ends, continues))
        if node.type == "for_range_loop":
            parts = self.range_for(node, inner.scope)
        else:
            parts = [(child, inner.scope) for child in node.named_children]
        if tested:
            ends.append(inner)
        pending.append(Finish(scope, parent, ends))
        pending.extend((child, inner) for child, _ in reversed(parts))

    def loop_header(self, node: tree_sitter.Node, parent: Arm) -> None:
        """Join reachable continues and fallthrough before visiting the body."""
        graph = self.jumps.graph
        if graph is None:
            return
        pos = node.start_byte
        graph.sources[pos] = [
            src for src in graph.predecessors.get(pos, ()) if pos < src < node.end_byte
        ]
        if path := graph.backward(parent.scope, pos):
            inputs = [parent.scope, path] if parent.live else [path]
            parent.live = parent.scope.join_incoming(inputs, skipped=self.skipped)

    def switch_statement(
        self, node: tree_sitter.Node, parent: Arm, pending: list[Visit | Finish]
    ) -> None:
        """Dispatch to each case after evaluating the switch initializer once."""
        body = node.child_by_field_name("body")
        scope = self.test_condition(node, parent.scope.fork().block())
        if not body:
            return
        entry = parent.child(scope)
        ends = []
        if not any(
            c.type == "case_statement" and c.child_by_field_name("value") is None
            for c in body.named_children
        ):
            ends.append(entry)
        continues = parent.control.continues if parent.control else None
        inner = Arm(scope.fork(), False, Control(entry, ends, continues))
        ends.append(inner)
        pending.append(Finish(parent.scope, parent, ends))
        pending.append((body, inner))

    def try_statement(
        self, node: tree_sitter.Node, parent: Arm, pending: list[Visit | Finish]
    ) -> None:
        """A try can continue when its body or any handler completes."""
        branches = [
            child
            for child in node.named_children
            if child.type in ("compound_statement", "catch_clause")
        ]
        arms = [parent.child(parent.scope.fork()) for child in branches]
        pending.append(Finish(parent.scope, parent, arms))
        pending.extend(zip(reversed(branches), reversed(arms), strict=True))

    def exit_statement(self, node: tree_sitter.Node, arm: Arm) -> None:
        if node.type == "goto_statement":
            if arm.live and (label := node.child_by_field_name("label")):
                self.jumps.jump(
                    self.label_key(label), arm.scope, position=node.start_byte
                )
        else:
            for child in node.named_children:
                self.evaluate(child, arm.scope)
        if arm.live and arm.control:
            self.control_exit(node.type, arm)
        arm.stop()

    def control_exit(self, kind: str, arm: Arm) -> None:
        control = arm.control
        assert control is not None
        if kind == "break_statement":
            control.ends.append(arm.child(arm.scope.fork()))
        elif kind == "continue_statement" and control.continues is not None:
            control.continues.append(arm.child(arm.scope.fork()))

    def affects_flow(self, node: tree_sitter.Node) -> bool:
        index = bisect.bisect_left(self.flow, node.start_byte)
        if index < len(self.flow) and self.flow[index] < node.end_byte:
            return True
        first = bisect.bisect_left(self.direct, (node.start_byte, ""))
        return first < len(self.direct) and self.direct[first][0] < node.end_byte

    def branch(
        self, node: tree_sitter.Node, parent: Arm, pending: list[Visit | Finish]
    ) -> None:
        tested = self.test_condition(node, parent.scope)
        yes = parent.child(tested.fork())
        no = parent.child(tested)
        pending.append(Finish(parent.scope, parent, [yes, no]))
        for field, arm in (("alternative", no), ("consequence", yes)):
            child = node.child_by_field_name(field)
            if child is None:
                continue
            if child.type == "declaration" or (
                child.type == "else_clause"
                and any(c.type == "declaration" for c in child.named_children)
            ):
                arm.scope = arm.scope.block()
            pending.append((child, arm))

    def skipped(self, scope: Scope, name: str, old: Value) -> Value:
        return self.constants.get(
            (scope.identity, name), dataclasses.replace(old, known=None)
        )

    def statement(
        self, node: tree_sitter.Node, scope: Scope
    ) -> list[tuple[tree_sitter.Node, Scope]]:
        kind = node.type
        if kind == "if_statement":
            return self.if_statement(node, scope)
        elif kind in PREPROCESSOR_TESTS:
            return [(child, scope) for child in branches(node)]
        elif kind == "catch_clause":
            return self.catch(node, scope)
        elif kind in STATEMENT_CONTAINERS:
            return [(child, scope) for child in node.named_children]
        self.simple_statement(node, scope)
        return []

    def simple_statement(self, node: tree_sitter.Node, scope: Scope) -> None:
        kind = node.type
        if kind == "expression_statement":
            for child in node.named_children:
                self.evaluate(child, scope)
        elif kind == "lambda_expression":
            self.lambda_expression(node, scope)
        elif kind == "function_definition":
            self.function(node, scope)
        elif kind == "declaration":
            self.declaration(node, scope)
        elif kind == "type_definition":
            self.type_definition(node, scope)
        elif kind in ("preproc_def", "preproc_function_def"):
            self.macro(node)
        else:
            self.name_statement(node, scope)

    def name_statement(self, node: tree_sitter.Node, scope: Scope) -> None:
        kind = node.type
        if kind == "namespace_definition":
            self.namespace(node, scope)
        elif kind == "namespace_alias_definition":
            self.namespace_alias(node, scope)
        elif kind == "using_declaration":
            self.using(node, scope)
        elif kind == "alias_declaration":
            self.alias(node, scope)
        else:
            self.evaluate(node, scope)

    def range_for(
        self, node: tree_sitter.Node, inner_scope: Scope
    ) -> list[tuple[tree_sitter.Node, Scope]]:
        """
        `for (T x : range) body`: `x` is bound in the loop with no known
        value. Returns the body, to be walked.
        """
        type_node = node.child_by_field_name("type")
        declarator = node.child_by_field_name("declarator")
        body = node.child_by_field_name("body")
        for child in node.named_children:
            if child not in (type_node, declarator, body):
                self.walk(child, inner_scope)
        if type_node is not None:
            self.reference(type_node, inner_scope)
        auto = type_node is not None and type_node.type == "placeholder_type_specifier"
        self.bind_unknown(
            declarator,
            None if auto else self.type_of(type_node, inner_scope),
            inner_scope,
        )
        return [] if body is None else [(body, inner_scope)]

    def catch(
        self, node: tree_sitter.Node, scope: Scope
    ) -> list[tuple[tree_sitter.Node, Scope]]:
        """
        `catch (T x) body`: `x` is bound in the handler with no known value.
        Returns the body, to be walked.
        """
        inner_scope = scope.fork().block()
        parameters = node.child_by_field_name("parameters")
        for parameter in parameters.named_children if parameters else []:
            type_node = parameter.child_by_field_name("type")
            if type_node is not None:
                self.reference(type_node, scope)
            declarator = parameter.child_by_field_name("declarator")
            self.declarator_types(declarator, scope)
            self.bind_unknown(declarator, self.type_of(type_node, scope), inner_scope)
        body = node.child_by_field_name("body")
        return [] if body is None else [(body, inner_scope)]

    def bind_unknown(
        self, declarator: tree_sitter.Node | None, name_type: Type | None, scope: Scope
    ) -> None:
        """
        Binds the names `declarator` declares, also those of a structured
        binding `[a, b]`, as values with no known value.
        """
        if (
            declarator is not None
            and declarator.type == "structured_binding_declarator"
        ):
            for child in declarator.named_children:
                if child.type == "identifier":
                    scope.bind(self.text(child), Value(None))
            return
        name = declared_name(declarator)
        if name is not None:
            scope.bind(self.text(name), Value(name_type))

    def namespace(self, node: tree_sitter.Node, scope: Scope) -> None:
        """
        A namespace body: names in it are looked up in the namespace first.
        Inline and anonymous namespaces add no name.
        """
        name = node.child_by_field_name("name")
        body = node.child_by_field_name("body")
        full = self.namespace_of(scope)
        if name is not None and not any(c.type == "inline" for c in node.children):
            full = "::".join(
                part for part in (full, self.namespace_name(name, scope)) if part
            )
        inner_scope = Scope(scope)
        if full:
            self.namespaces[inner_scope] = full
        for child in body.named_children if body else []:
            self.walk(child, inner_scope)

    def namespace_of(self, scope: Scope | None) -> str:
        """The full name of the innermost namespace around `scope`."""
        while scope is not None:
            if scope in self.namespaces:
                return self.namespaces[scope]
            scope = scope.parent
        return ""

    def namespace_name(self, node: tree_sitter.Node, scope: Scope) -> str:
        """A namespace name as written, through namespace aliases."""
        first, _, rest = "".join(self.text(node).split()).partition("::")
        binding = scope.lookup(first)
        if isinstance(binding, Namespace):
            first = binding.name
        return f"{first}::{rest}" if rest else first

    def namespace_alias(self, node: tree_sitter.Node, scope: Scope) -> None:
        """`namespace B = Botan;`"""
        name = node.child_by_field_name("name")
        target = next((c for c in node.named_children if c != name), None)
        if name is not None and target is not None:
            full = self.namespace_name(target, scope).removeprefix("::")
            scope.bind(self.text(name), Namespace(full))

    def using(self, node: tree_sitter.Node, scope: Scope) -> None:
        """
        `using namespace N;` makes N's names visible in the scope; `using
        N::X;` binds X to N::X, and names it.
        """
        target = next(iter(node.named_children), None)
        if target is None:
            return
        if any(child.type == "namespace" for child in node.children):
            name = self.namespace_name(target, scope).removeprefix("::")
            self.directives.setdefault(scope.identity, []).append(name)
            return
        symbol = self.resolve(target, scope)
        if symbol is not None:
            self.record(symbol, target)
            scope.bind(symbol.name.rpartition("::")[2], symbol)

    def alias(self, node: tree_sitter.Node, scope: Scope) -> None:
        """`using A = T;`: like a typedef."""
        name = node.child_by_field_name("name")
        type_node = node.child_by_field_name("type")
        if type_node is not None:
            self.reference(type_node, scope)
        if name is None:
            return
        target = self.type_of(type_node, scope)
        if isinstance(target, Symbol):
            scope.bind(self.text(name), target)
        else:
            scope.bind(self.text(name), LocalType(self.text(name)))

    def macro(self, node: tree_sitter.Node) -> None:
        """
        The body of a `#define`, parsed as code: the calls and other
        references in it are uses, reported where they are written, except
        in `defined` feature tests. Its parameters are local names; uses of
        macros are not expanded.
        """
        value = node.child_by_field_name("value")
        if value is None:
            return
        scope = Scope(self.file_scope)
        parameters = node.child_by_field_name("parameters")
        for parameter in parameters.named_children if parameters else []:
            if parameter.type == "identifier":
                scope.bind(self.text(parameter), Value(None))
        # Feature tests, `defined(X)` and `defined X`, are not uses.
        code = FEATURE_TEST.sub(_blank, self.data[value.start_byte : value.end_byte])
        walker, root = self.reparse(value.start_byte, value.end_byte, code)
        for child in root.named_children:
            walker.walk(child, scope)
        # An object-like macro defined once as a value is a constant.
        name = node.child_by_field_name("name")
        statements = root.named_children
        if (
            node.type == "preproc_def"
            and name is not None
            and self.text(name) not in self.redefined
            and not self.declared(self.text(name))
            and len(statements) == 1
            and statements[0].type == "expression_statement"
            and len(statements[0].named_children) == 1
        ):
            known = walker.known(statements[0].named_children[0], scope)
            if known is not None:
                self.file_scope.bind(self.text(name), Value(None, known))

    def test_condition(self, node: tree_sitter.Node, scope: Scope) -> Scope:
        condition = node.child_by_field_name("condition")
        if condition is None:
            return scope
        if condition.child_by_field_name("initializer") or any(
            part.type == "declaration" for part in condition.named_children
        ):
            scope = scope.block()
        self.walk(condition, scope)
        return scope

    def if_statement(
        self, node: tree_sitter.Node, scope: Scope
    ) -> list[tuple[tree_sitter.Node, Scope]]:
        """
        An `if` and its `else if` chain, which can be thousands long: returns
        their parts, each with the scope of its branch.
        """
        parts: list[tuple[tree_sitter.Node, Scope]] = []
        current: tree_sitter.Node | None = node
        while current is not None and current.type == "if_statement":
            branch = scope.block()
            alternative = current.child_by_field_name("alternative")
            parts.extend(
                (child, branch)
                for child in current.named_children
                if child != alternative
            )
            current = None
            if alternative is not None:
                rest = alternative.named_children
                if len(rest) == 1 and rest[0].type == "if_statement":
                    scope = branch
                    current = rest[0]
                else:
                    else_scope = branch.block()
                    parts.extend((child, else_scope) for child in rest)
        return parts

    def function(
        self, node: tree_sitter.Node, scope: Scope, owner: LocalType | None = None
    ) -> None:
        """
        A function definition; `owner` is the class whose body defines it.
        The body of a method, also one defined outside its class
        (`void S::run() {...}`), sees the class's members and `this`.
        """
        if self.skip is not None and self.skip.holds(node.start_byte, node.end_byte):
            return
        declarator = node.child_by_field_name("declarator")
        result = node.child_by_field_name("type")
        if result is not None:
            self.reference(result, scope)
        self.declarator_types(declarator, scope)
        name = function_name(declarator)
        if owner is None and name is not None and name.type == "qualified_identifier":
            owner = self.method_owner(name, scope)
        body_scope = Scope(scope if owner is None else self.member_scope(owner, scope))
        self.parameters(declarator, body_scope)
        body = node.child_by_field_name("body")
        if name is not None and name.type == "identifier" and owner is None:
            results = self.results(result, declarator, scope)
            previous = scope.get(self.text(name))
            self.declare_function(self.text(name), scope, results)
            binding = scope.get(self.text(name))
            if (
                not previous
                and isinstance(binding, LocalFunction)
                and body
                and declarator
            ):
                literal = self.literal_return(node, body, declarator)
                scope.bind(
                    self.text(name), dataclasses.replace(binding, literal=literal)
                )
        self.function_body(node, body, body_scope)

    def function_body(
        self, node: tree_sitter.Node, body: tree_sitter.Node | None, body_scope: Scope
    ) -> None:
        if (
            body is not None
            and self.only is not None
            and not self.only.meets(node.start_byte, node.end_byte)
        ):
            return
        outer = self.enter(body) if body is not None else None
        for child in node.named_children:
            if child.type == "declaration":
                # K&R parameter declarations.
                self.declaration(child, body_scope)
            elif child == body:
                self.body(node, child, body_scope)
        if outer is not None:
            self.leave(outer)

    def literal_return(
        self,
        node: tree_sitter.Node,
        body: tree_sitter.Node,
        declarator: tree_sitter.Node,
    ) -> Literal | None:
        """A file-local function returning a pointer to a string literal."""
        if not any(
            c.type == "storage_class_specifier" and self.text(c) == "static"
            for c in node.named_children
        ):
            return None
        if declarator.type != "pointer_declarator" or body.named_child_count != 1:
            return None
        function = declarator.child_by_field_name("declarator")
        parameters = function.child_by_field_name("parameters") if function else None
        if not parameters or self.text(parameters) not in ("()", "(void)"):
            return None
        statement = body.named_children[0]
        if statement.type != "return_statement" or statement.named_child_count != 1:
            return None
        value = statement.named_children[0]
        if value.type != "string_literal":
            return None
        literal = self.known(value, self.file_scope)
        return literal if isinstance(literal, Literal) else None

    def method_owner(self, name: tree_sitter.Node, scope: Scope) -> LocalType | None:
        """
        The class declared in the file whose method an out-of-class
        definition named `name` defines: `S` for `void S::run()`, also
        from outside the namespace that declares it, `void app::S::run()`.
        """
        qualifier = qualified_name(self.data, name).rpartition("::")[0]
        binding = scope.lookup(qualifier)
        if isinstance(binding, LocalType):
            return binding
        first, _, rest = qualifier.partition("::")
        alias = scope.lookup(first)
        if isinstance(alias, Namespace):
            qualifier = f"{alias.name}::{rest}" if rest else alias.name
        for full in self.candidates(qualifier, scope):
            if full in self.classes:
                return self.classes[full]
        return None

    def lambda_expression(self, node: tree_sitter.Node, scope: Scope) -> None:
        """A lambda's body sees the enclosing scope and its parameters."""
        body_scope = Scope(scope)
        declarator = node.child_by_field_name("declarator")
        if declarator is not None:
            self.declarator_types(declarator, scope)
            self.parameters(declarator, body_scope)
        body = node.child_by_field_name("body")
        if body is not None:
            outer = self.enter(body)
            self.body(node, body, body_scope)
            self.leave(outer)

    def declare_function(
        self, name: str, scope: Scope, results: tuple[Type | None, ...] = ()
    ) -> None:
        """
        A function declared in a namespace or a block: it does not shadow a
        catalog name (it is that function); a function the catalog does not
        declare is a local function.
        """
        if not any(self.declared(full) for full in self.candidates(name, scope)):
            scope.bind(name, LocalFunction(results))

    def results(
        self,
        type_node: tree_sitter.Node | None,
        declarator: tree_sitter.Node | None,
        scope: Scope,
    ) -> tuple[Type | None, ...]:
        """The result types of a function declared with these nodes."""
        if not returns_directly(declarator):
            return ()
        return (self.type_of(type_node, scope),)

    def parameters(self, declarator: tree_sitter.Node | None, scope: Scope) -> None:
        """Binds the parameters of the function `declarator` declares."""
        current = inner(declarator)
        while current is not None and current.type not in (
            "function_declarator",
            "abstract_function_declarator",
            "lambda_declarator",
        ):
            current = inner(current.child_by_field_name("declarator"))
        parameters = current and current.child_by_field_name("parameters")
        if parameters is None:
            return
        for parameter in parameters.named_children:
            if parameter.type == "identifier":
                # A K&R parameter name, typed by a later declaration.
                scope.bind(self.text(parameter), Value(None))
                continue
            name = declared_name(parameter.child_by_field_name("declarator"))
            if name is not None:
                type_node = parameter.child_by_field_name("type")
                scope.bind(self.text(name), Value(self.type_of(type_node, scope)))

    def declaration(self, node: tree_sitter.Node, scope: Scope) -> None:
        type_node = node.child_by_field_name("type")
        if type_node is not None:
            self.reference(type_node, scope)
        declared = self.type_of(type_node, scope)
        # The site of a catalog type that the declaration constructs.
        constructed = (
            self.produced.get(_key(type_node))
            if type_node is not None
            and isinstance(declared, Symbol)
            and self.catalog.is_type(declared)
            else None
        )
        constant = any(
            child.type == "type_qualifier" and self.text(child) == "const"
            for child in node.children
        )
        for declarator in node.children_by_field_name("declarator"):
            if (arguments := self.construction(declarator, scope)) is not None:
                self.construct_local(
                    declarator,
                    arguments,
                    scope,
                    declared=declared,
                    constructed=constructed,
                )
                continue
            self.declarator_types(declarator, scope)
            if (name := function_name(declarator)) is not None:
                # A function declaration, at file scope or in a block.
                results = self.results(type_node, declarator, scope)
                self.declare_function(self.text(name), scope, results)
                continue
            self.declare_local(
                node,
                declarator,
                scope,
                declared=declared,
                constructed=constructed,
                constant=constant,
            )

    def construct_local(
        self,
        declarator: tree_sitter.Node,
        arguments: tree_sitter.Node,
        scope: Scope,
        *,
        declared: Type | None,
        constructed: SiteValue | None,
    ) -> None:
        walker, root = self.reparse(arguments.start_byte, arguments.end_byte)
        for child in root.named_children:
            walker.walk(child, scope)
        if constructed is not None:
            values = [
                walker.known(child, scope)
                for statement in root.named_children
                for child in statement.named_children
                if child.type != "comment"
            ]
            self.arguments(constructed.site, values)
            self.construct(constructed.site)
        name = declared_name(declarator)
        if name is not None:
            known = self.stable(self.text(name), constructed, False, declared, scope)
            scope.bind(self.text(name), Value(declared, known))
            if self.jumps.graph:
                self.jumps.graph.save(scope, self.text(name), name.start_byte)

    def declare_local(
        self,
        node: tree_sitter.Node,
        declarator: tree_sitter.Node,
        scope: Scope,
        *,
        declared: Type | None,
        constructed: SiteValue | None,
        constant: bool,
    ) -> None:
        type_node = node.child_by_field_name("type")
        # A declaration in a condition, `if (auto x = f())`, has a value.
        value = node.child_by_field_name("value")
        target = declarator
        if declarator.type == "init_declarator":
            value = declarator.child_by_field_name("value")
            target = declarator.child_by_field_name("declarator")
        value_type = self.evaluate(value, scope) if value is not None else None
        name = declared_name(target)
        if name is None:
            return
        auto = type_node is not None and type_node.type == "placeholder_type_specifier"
        known = self.initial(value, declared, constructed, scope)
        if isinstance(declared, LocalType) and isinstance(known, Literal):
            known = None
        # `const char name[] = "..."` is constant; `const T *p` is not.
        # An array that is not constant can be changed without naming
        # it, `strcpy(name, ...)`, `char *p = name`.
        constant_object = (
            constant
            and target is not None
            and (
                target.type in ("identifier", "array_declarator")
                or (
                    target.type == "pointer_declarator"
                    and any(
                        c.type == "type_qualifier" and self.text(c) == "const"
                        for c in target.named_children
                    )
                )
            )
        )
        if not constant and target and target.type == "array_declarator":
            known = None
        if type_node is not None:
            known = _converted(known, self.text(type_node))
        name_type = value_type if auto else declared
        known = self.stable(self.text(name), known, constant_object, name_type, scope)
        local = Local(name_type, known, self.text(type_node) if type_node else "")
        scope.bind(self.text(name), local)
        static = (
            constant_object
            and isinstance(known, Literal)
            and self.static_literal(node, value)
        )
        self.save_local(scope, name, local, static)

    def save_local(
        self, scope: Scope, name: tree_sitter.Node, local: Local, static: bool
    ) -> None:
        if static:
            self.constants[scope.identity, self.text(name)] = local
        if graph := self.jumps.graph:
            graph.save(scope, self.text(name), name.start_byte)
            if static:
                graph.stable |= graph.bits.get(name.start_byte, 0)

    def static_literal(
        self, node: tree_sitter.Node, value: tree_sitter.Node | None
    ) -> bool:
        if not value or value.type not in (
            "string_literal",
            "number_literal",
            "char_literal",
            "raw_string_literal",
        ):
            return False
        return any(
            c.type == "storage_class_specifier" and self.text(c) == "static"
            for c in node.named_children
        )

    def initial(
        self,
        value: tree_sitter.Node | None,
        declared: Type | None,
        constructed: SiteValue | None,
        scope: Scope,
    ) -> Argument | None:
        """
        The known value a declaration initialises its name with: the value
        of `= x`, of a smart pointer's `(x)`, or the construction of a
        catalog type, `T x(args)` or `T x{args}`, with `args` on its site.
        """
        if value is None:
            return constructed
        if value.type not in ("argument_list", "initializer_list"):
            return self.known(value, scope)
        values = [child for child in value.named_children if child.type != "comment"]
        if constructed is not None:
            self.arguments(constructed.site, [self.known(v, scope) for v in values])
            self.construct(constructed.site)
            return constructed
        if isinstance(declared, Pointer) and len(values) == 1:
            return self.known(values[0], scope)
        return None

    def stable(
        self,
        name: str,
        known: Argument | None,
        constant: bool,
        name_type: Type | None,
        scope: Scope,
    ) -> Argument | None:
        """
        The known value a name of type `name_type` declared with `known`
        in `scope` keeps. Track direct local assignments unless a call or
        an indirect write might also change the value.
        """
        if constant:
            return known
        if self.unstable is None or name in self.unstable:
            return None
        if known is not None and any(
            self.changes(call, name, name_type, scope)
            for call in self.changing.get(name, ())
        ):
            return None
        return known

    def changes(
        self, call: Call, name: str, name_type: Type | None, scope: Scope
    ) -> bool:
        """
        Whether a C++ call can change the local `name` of type `name_type`
        passed to it or whose object it is: a call that is not of a catalog
        function or method can. A smart pointer's `get` cannot.
        """
        if call.member is None:
            if not call.function:
                return True
            return self.resolve_name(list(call.function), scope, call.absolute) is None
        owner_type: Type | None = None
        if call.object or call.owner == name:
            owner_type = name_type
        elif call.owner is not None:
            binding = scope.lookup(call.owner)
            owner_type = binding.type if isinstance(binding, Value) else None
        if isinstance(owner_type, Pointer):
            if not call.arrow:
                return not (call.object and call.member in POINTER_READS)
            owner_type = owner_type.pointee
        return not isinstance(self.member_of(owner_type, call.member), Symbol)

    def construction(
        self, declarator: tree_sitter.Node, scope: Scope
    ) -> tree_sitter.Node | None:
        """
        The arguments of a construction that tree-sitter parsed as a
        function declaration (the most vexing parse), e.g.
        `StringSource ss(plain, true, new HashFilter(h))`: a parameter list
        holding `new`, a literal, `this` or a name bound to a value.
        """
        current = inner(declarator)
        if current is None or current.type != "function_declarator":
            return None
        name = current.child_by_field_name("declarator")
        parameters = current.child_by_field_name("parameters")
        if name is None or name.type != "identifier" or parameters is None:
            return None
        for parameter in parameters.named_children:
            if parameter.type in ("comment", "variadic_parameter"):
                continue
            if parameter.type != "parameter_declaration":
                return parameters
            type_node = parameter.child_by_field_name("type")
            if type_node is None:
                continue
            if self.text(type_node) in NOT_TYPES or type_node.type.endswith("literal"):
                return parameters
            if type_node.type == "type_identifier" and isinstance(
                scope.lookup(self.text(type_node)), Value
            ):
                return parameters
        return None

    def type_definition(self, node: tree_sitter.Node, scope: Scope) -> None:
        """
        A typedef: a name for a catalog type stands for that type, other
        names are local types.
        """
        type_node = node.child_by_field_name("type")
        if type_node is not None:
            self.reference(type_node, scope)
        for declarator in node.children_by_field_name("declarator"):
            self.declarator_types(declarator, scope)
            name = declared_name(declarator)
            if name is None:
                continue
            target = self.type_of(type_node, scope) if declarator == name else None
            if isinstance(target, Symbol):
                scope.bind(self.text(name), target)
            else:
                scope.bind(self.text(name), LocalType(self.text(name)))

    def declarator_types(
        self, declarator: tree_sitter.Node | None, scope: Scope
    ) -> None:
        """
        References the types of the parameters in a declarator, also of
        function pointers, and evaluates array sizes:
        `(*cb)(CTX *c)`, `md[SHA256_DIGEST_LENGTH]`.
        """
        pending = [declarator] if declarator is not None else []
        while pending:
            current = pending.pop()
            if current.type == "array_declarator":
                size = current.child_by_field_name("size")
                if size is not None:
                    self.evaluate(size, scope)
            elif current.type == "parameter_list":
                for parameter in current.named_children:
                    type_node = parameter.child_by_field_name("type")
                    if type_node is not None:
                        self.reference(type_node, scope)
                    nested = parameter.child_by_field_name("declarator")
                    if nested is not None:
                        self.declarator_types(nested, scope)
                    default = parameter.child_by_field_name("default_value")
                    if default is not None:
                        self.evaluate(default, scope)
                continue
            elif current.type not in DECLARATOR_PARTS:
                continue
            pending.extend(reversed(current.named_children))

    # Expressions.

    def evaluate(self, node: tree_sitter.Node, scope: Scope) -> Type | None:
        """
        Walks the expression `node`, recording sites, and returns its type.
        Generated code nests calls, operators and initializer lists deeper
        than recursion allows, so each subexpression is evaluated by a
        generator (`expression`) that yields the subexpressions it needs the
        types of, and the generators are run from a stack. Names and
        skipped nodes, most of the nodes, need no generator.
        """
        if node.type == "identifier":
            return self.name(node, scope)[1]
        stack = [self.expression(node, scope)]
        found: Type | None = None
        while stack:
            try:
                child = stack[-1].send(found)
            except StopIteration as stop:
                stack.pop()
                found = stop.value
            else:
                kind = child.type
                if kind == "identifier":
                    found = self.name(child, scope)[1]
                elif kind in SKIPPED:
                    found = None
                else:
                    stack.append(self.expression(child, scope))
                    found = None
        return found

    def expression(self, node: tree_sitter.Node, scope: Scope) -> Expression:
        """
        Walks the expression `node`, yielding each subexpression to have
        it evaluated and receive its type, and returns the type of `node`.
        """
        kind = node.type
        if kind in SKIPPED:
            return None
        if kind in ("identifier", "qualified_identifier", "template_function"):
            return self.name(node, scope)[1]
        if kind == "this":
            binding = scope.lookup("this")
            return binding.type if isinstance(binding, Value) else None
        if kind in TYPE_NODES:
            self.reference(node, scope)
            return self.type_of(node, scope)
        if kind == "call_expression":
            return (yield from self.call(node, scope))
        if kind == "field_expression":
            target = yield from self.member(node, scope)
            if isinstance(target, Symbol):
                if self.catalog.declares(target):
                    self.record(target, node, self.receiver(node, scope))
                return self.catalog.field_type(target)
            return target.type if isinstance(target, Value) else None
        if kind in ("parenthesized_expression", "pointer_expression"):
            argument = node.child_by_field_name("argument") or node.named_children[0]
            found = yield argument
            star = kind == "pointer_expression" and node.children[0].type == "*"
            if star and isinstance(found, Pointer):
                return found.pointee
            return found
        if kind == "assignment_expression":
            return (yield from self.assignment(node, scope))
        if kind == "conditional_expression":
            # `c ? x : y` has the type of `x` or of `y`, whichever is known.
            condition = node.child_by_field_name("condition")
            found = None
            for child in node.named_children:
                child_type = yield child
                if found is None and child != condition:
                    found = child_type
            return found
        if kind == "subscript_expression":
            # An element of an array or a pointer: declarations record the
            # type of the elements, `T *p` and `T a[n]` as `T`.
            argument = node.child_by_field_name("argument")
            found = None
            for child in node.named_children:
                child_type = yield child
                if child == argument:
                    found = child_type
            return found.pointee if isinstance(found, Pointer) else found
        if kind == "new_expression":
            return (yield from self.new_expression(node, scope))
        if kind in ("cast_expression", "compound_literal_expression"):
            type_node = node.child_by_field_name("type")
            for child in node.named_children:
                yield child
            if kind == "compound_literal_expression" and type_node is not None:
                # `(T){...}` has the value of the site of `T`.
                site = self.produced.get(_key(type_node))
                if site is None and type_node.type == "type_descriptor":
                    inner_type = type_node.child_by_field_name("type")
                    site = inner_type and self.produced.get(_key(inner_type))
                if site is not None:
                    self.produced[_key(node)] = site
            return self.type_of(type_node, scope)
        if kind == "initializer_pair":
            value = node.child_by_field_name("value")
            if value is not None:
                yield value
            return None
        if kind in ("declaration", "function_definition") or kind in SCOPES:
            # Statements inside expressions: GNU statement expressions,
            # lambdas, and what tree-sitter recovers inside `ERROR` nodes.
            self.walk(node, scope)
            return None
        if kind == "enumerator":
            value = node.child_by_field_name("value")
            if value is not None:
                yield value
            name = node.child_by_field_name("name")
            if name is not None:
                known = self.known(value, scope) if value is not None else None
                scope.bind(self.text(name), Value(None, known))
            return None
        # Operator chains are thousands long in generated code.
        for child in operands(node) if kind in CHAINS else node.named_children:
            if child.type in STATEMENTS:
                self.walk(child, scope)
            else:
                yield child
        return None

    def new_expression(self, node: tree_sitter.Node, scope: Scope) -> Expression:
        type_node = node.child_by_field_name("type")
        for child in node.named_children:
            if child.type not in SKIPPED:
                yield child
        site = self.produced.get(_key(type_node)) if type_node else None
        if site is not None:
            arguments = node.child_by_field_name("arguments")
            values = [
                self.known(child, scope)
                for child in (arguments.named_children if arguments else [])
                if child.type != "comment"
            ]
            self.arguments(site.site, values)
            self.construct(site.site)
            self.produced[_key(node)] = site
        return self.type_of(type_node, scope)

    def assignment(self, node: tree_sitter.Node, scope: Scope) -> Expression:
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        operator = node.child_by_field_name("operator")
        if left:
            yield left
            site = self.produced.get(_key(unparenthesized(left)))
            if site is not None:
                self.sites[site.site] = dataclasses.replace(
                    self.sites[site.site], syntax=Syntax.WRITE
                )
        found = (yield right) if right else None
        if left and _direct(left):
            name = self.text(left)
            old = scope.lookup(name)
            known = None
            if isinstance(old, Local) and operator and operator.type == "=" and right:
                value = _converted(self.known(right, scope), old.spelling)
                if not (isinstance(old.type, LocalType) and isinstance(value, Literal)):
                    known = self.stable(name, value, False, old.type, scope)
            scope.assign(name, known)
            if self.jumps.graph:
                self.jumps.graph.save(scope, name, left.start_byte)
        return found

    def name(
        self, node: tree_sitter.Node, scope: Scope
    ) -> tuple[Symbol | LocalFunction | LocalType | None, Type | None]:
        """
        A name in an expression: records it if it names a catalog symbol, and
        returns what it names and the type of its value.
        """
        symbol = self.resolve(node, scope)
        self.template_arguments(node, scope)
        if symbol is not None:
            self.record(symbol, node)
            return symbol, self.catalog.field_type(symbol)
        if node.type == "identifier":
            binding = scope.lookup(self.text(node))
            if isinstance(binding, Value):
                return None, binding.type
            if isinstance(binding, (LocalFunction, LocalType)):
                return binding, None
            this = scope.lookup("this")
            if binding is None and isinstance(this, Value):
                # In a method, a member that its class inherits.
                member = self.member_of(this.type, self.text(node))
                if isinstance(member, Symbol):
                    self.record(member, node)
                    return member, self.catalog.field_type(member)
                if isinstance(member, Value):
                    return None, member.type
                return member, None
        return None, None

    def call(self, node: tree_sitter.Node, scope: Scope) -> Expression:
        """A call; returns the type of its result, if known."""
        function = node.child_by_field_name("function")
        if function is not None:
            function = unparenthesized(function)
        arguments = node.child_by_field_name("arguments")
        result: Type | None = None
        if function is None:
            pass
        elif function.type == "field_expression":
            result = yield from self.method_call(function, scope)
        elif function.type in (
            "identifier",
            "qualified_identifier",
            "template_function",
        ):
            target, _ = self.name(function, scope)
            result = self.call_result(function, target, scope)
        else:
            callee = yield function
            if isinstance(callee, LocalType) and function.type in TYPE_NODES:
                result = callee  # a construction, `Thing(...)`
        if arguments is not None:
            yield arguments
        values = [
            child
            for child in (arguments.named_children if arguments else [])
            if child.type != "comment"
        ]
        self.record_call(node, function, values, scope)
        return result

    def record_call(
        self,
        node: tree_sitter.Node,
        function: tree_sitter.Node | None,
        values: list[tree_sitter.Node],
        scope: Scope,
    ) -> None:
        """Attach arguments to the callee and carry the result through casts."""
        site = self.produced.get(_key(function)) if function is not None else None
        if site is not None:
            self.arguments(
                site.site,
                [self.known(v, scope) for v in values],
                null_arguments=tuple(
                    i for i, v in enumerate(values, 1) if self.null_pointer(v)
                ),
            )
            if self.catalog.is_type(self.sites[site.site].target):
                self.construct(site.site)
            self.produced[_key(node)] = site
        elif (
            function is not None
            and function.type == "template_function"
            and qualified_name(self.data, function) in CASTS
            and len(values) == 1
            and isinstance(cast := self.known(values[0], scope), SiteValue)
        ):
            self.produced[_key(node)] = cast

    def null_pointer(self, node: tree_sitter.Node) -> bool:
        """Recognize direct null pointer constants without following variables."""
        node = unparenthesized(node)
        while node.type == "cast_expression":
            target = node.child_by_field_name("type")
            value = node.child_by_field_name("value")
            if target is None or value is None:
                return False
            declarator = target.child_by_field_name("declarator")
            if declarator is None or declarator.type != "abstract_pointer_declarator":
                return False
            node = unparenthesized(value)
        if node.type == "number_literal":
            # Zero still supplies a normal integer to rules that read numbers.
            return c_int(self.text(node)) == 0
        return node.type == "null"

    def call_result(
        self,
        function: tree_sitter.Node,
        target: Symbol | LocalFunction | LocalType | None,
        scope: Scope,
    ) -> Type | None:
        """The type of `function(...)`, where `function` names `target`."""
        if isinstance(target, Symbol):
            if self.catalog.is_type(target):
                return target  # a construction, `Botan::AES_128(...)`
            returns = self.catalog.returns(target)
            return returns[0] if returns else None
        if isinstance(target, LocalFunction):
            return target.returns[0] if target.returns else None
        if isinstance(target, LocalType):
            return target
        name = qualified_name(self.data, function)
        argument = template_argument(function)
        if argument is not None:
            if name in POINTER_FACTORIES or f"std::{name}" in POINTER_FACTORIES:
                return Pointer(name, pointee=self.type_of(argument, scope))
            if name in CASTS:
                return self.type_of(argument, scope)
        return None

    def method_call(self, function: tree_sitter.Node, scope: Scope) -> Expression:
        """`x.m(...)` or `x->m(...)`: records a catalog method."""
        field = function.child_by_field_name("field")
        argument = function.child_by_field_name("argument")
        if field is None or argument is None:
            return None
        if self.arrow(function) is False:
            receiver = yield argument
            if isinstance(receiver, Pointer):
                # Members of the smart pointer itself.
                if self.text(field) in ("get", "release"):
                    return receiver.pointee
                return None
            target = self.member_of(receiver, self.text(field))
        else:
            target = yield from self.member(function, scope)
        if isinstance(target, Symbol):
            self.record(target, function, self.receiver(function, scope))
            returns = self.catalog.returns(target)
            return returns[0] if returns else None
        if isinstance(target, LocalFunction):
            return target.returns[0] if target.returns else None
        return None

    def receiver(self, node: tree_sitter.Node, scope: Scope) -> SiteValue | None:
        """The value of the receiver of the field expression `node`, if known."""
        argument = node.child_by_field_name("argument")
        known = self.known(argument, scope) if argument is not None else None
        return known if isinstance(known, SiteValue) else None

    def arrow(self, node: tree_sitter.Node) -> bool:
        """Whether a field expression uses `->`."""
        operator = node.child_by_field_name("operator")
        return operator is not None and operator.type == "->"

    def member(
        self, node: tree_sitter.Node, scope: Scope
    ) -> Generator[
        tree_sitter.Node, Type | None, Symbol | Value | LocalFunction | None
    ]:
        """The member a field expression `x.f` or `x->f` names."""
        field = node.child_by_field_name("field")
        argument = node.child_by_field_name("argument")
        if field is None or argument is None:
            return None
        receiver = yield argument
        if isinstance(receiver, Pointer):
            if not self.arrow(node):
                return None  # a member of the smart pointer itself
            receiver = receiver.pointee
        return self.member_of(receiver, self.text(field))

    def member_of(
        self, owner: Type | None, name: str, seen: frozenset[int] = frozenset()
    ) -> Symbol | Value | LocalFunction | None:
        """
        The member `name` of a value of type `owner`: a catalog member
        (also inherited), or a field or method of a class declared in the
        file, or of its bases.
        """
        if isinstance(owner, Symbol):
            return find_member(self.catalog, owner, name, "::")
        if owner is None or isinstance(owner, Pointer) or id(owner) in seen:
            return None
        if name in owner.fields:
            return Value(owner.fields[name])
        if name in owner.methods:
            return owner.methods[name]
        for base in owner.embedded:
            found = self.member_of(base, name, seen | {id(owner)})
            if found is not None:
                return found
        return None

    # Types.

    def reference(self, node: tree_sitter.Node, scope: Scope) -> None:
        """
        Records a site for each catalog type that the type expression `node`
        names and walks the expressions in it: `Botan::GCM<Botan::AES_128>`
        names two, `STACK_OF(X509)` a macro and a type. A struct, union or
        enum tag names no type (`struct CTX` is not the typedef `CTX`).
        """
        kind = node.type
        if kind in NAMED_TYPES:
            symbol = self.resolve(node, scope)
            if symbol is not None:
                self.record(symbol, node)
            self.template_arguments(node, scope)
        elif kind == "type_descriptor":
            type_node = node.child_by_field_name("type")
            if type_node is not None:
                self.reference(type_node, scope)
            self.declarator_types(node.child_by_field_name("declarator"), scope)
        elif kind == "macro_type_specifier":
            name = node.child_by_field_name("name")
            if name is not None:
                self.evaluate(name, scope)
            type_node = node.child_by_field_name("type")
            if type_node is not None:
                self.reference(type_node, scope)
        elif kind in SPECIFIERS:
            self.specifier(node, scope)
        elif kind in ("decltype", "array_declarator", "parameter_list"):
            for child in node.named_children:
                self.evaluate(child, scope)
        elif kind not in SKIPPED:
            for child in node.named_children:
                self.reference(child, scope)

    def specifier(self, node: tree_sitter.Node, scope: Scope) -> None:
        """
        A struct, union, class or enum: its bases and members' types. In
        C++, a class with a body is a local type: its fields and methods are
        collected first, since a class is complete inside its methods' bodies,
        and then its members are walked in order.
        """
        name = node.child_by_field_name("name")
        body = node.child_by_field_name("body")
        bases: list[Type] = []
        for child in node.named_children:
            if child.type == "base_class_clause":
                for base in child.named_children:
                    if base.type != "access_specifier":
                        self.reference(base, scope)
                        if (base_type := self.type_of(base, scope)) is not None:
                            bases.append(base_type)
        if body is None:
            return
        owner: LocalType | None = None
        if self.grammar == "cpp" and name is not None:
            # In C++, a class name is a type name.
            owner = LocalType(self.text(name), embedded=bases)
            scope.bind(qualified_name(self.data, name), owner)
            full = "::".join(
                part
                for part in (self.namespace_of(scope), qualified_name(self.data, name))
                if part
            )
            self.classes[full] = owner
            if node.type != "enum_specifier":
                self.collect_members(owner, body, scope)
        body_scope = scope
        if owner is not None and node.type != "enum_specifier":
            body_scope = self.member_scope(owner, scope)
        for member in class_members(body):
            if member.type == "enumerator":
                self.evaluate(member, scope)
            elif member.type == "field_declaration":
                type_node = member.child_by_field_name("type")
                if type_node is not None:
                    self.reference(type_node, body_scope)
                for declarator in member.children_by_field_name("declarator"):
                    self.declarator_types(declarator, body_scope)
                default = member.child_by_field_name("default_value")
                if default is not None:
                    self.evaluate(default, body_scope)
            elif member.type == "function_definition":
                self.function(member, scope, owner)
            elif member.type not in ("access_specifier", "field_identifier"):
                self.walk(member, body_scope)

    def collect_members(
        self, owner: LocalType, body: tree_sitter.Node, scope: Scope
    ) -> None:
        """Records the fields and methods a class body declares."""
        for member in class_members(body):
            type_node = member.child_by_field_name("type")
            if member.type == "field_declaration":
                declarators = member.children_by_field_name("declarator")
            elif member.type == "function_definition":
                declarators = member.children_by_field_name("declarator")
            else:
                continue
            for declarator in declarators:
                name = function_name(declarator)
                if name is not None:
                    results = self.results(type_node, declarator, scope)
                    owner.methods[self.text(name)] = LocalFunction(results)
                elif (name := declared_name(declarator)) is not None:
                    owner.fields[self.text(name)] = self.type_of(type_node, scope)

    def member_scope(self, owner: LocalType, parent: Scope) -> Scope:
        """A scope with the members of the class `owner` and `this`."""
        scope = Scope(parent)
        for name, field_type in owner.fields.items():
            scope.bind(name, Value(field_type))
        for name, method in owner.methods.items():
            scope.bind(name, method)
        scope.bind("this", Value(owner))
        return scope

    def type_of(self, node: tree_sitter.Node | None, scope: Scope) -> Type | None:
        """The type a type expression denotes, without recording sites."""
        if node is None:
            return None
        if node.type == "type_descriptor":
            return self.type_of(node.child_by_field_name("type"), scope)
        if node.type in NAMED_TYPES:
            if node.type == "type_identifier":
                binding = scope.lookup(self.text(node))
                if isinstance(binding, LocalType):
                    return binding
            name = qualified_name(self.data, node)
            argument = template_argument(node)
            if argument is not None and (
                name in SMART_POINTERS or f"std::{name}" in SMART_POINTERS
            ):
                return Pointer(name, pointee=self.type_of(argument, scope))
            return self.resolve(node, scope)
        return None

    def template_arguments(self, node: tree_sitter.Node, scope: Scope) -> None:
        """
        Walks the template arguments of a name, including those of its
        qualifiers: `static_cast<decltype(f())>`, `a::b<c>::d`.
        """
        pending = [node]
        while pending:
            current = pending.pop()
            if current.type == "template_argument_list":
                for argument in current.named_children:
                    self.evaluate(argument, scope)
            elif current.type in (
                "qualified_identifier",
                "template_function",
                "template_type",
                "template_method",
            ):
                pending.extend(current.named_children)

    # Names.

    def declared(self, name: str) -> bool:
        if name not in self._declared:
            symbol = Symbol(name, self.modules)
            self._declared[name] = self.catalog.declares(symbol)
        return self._declared[name]

    def resolve(self, node: tree_sitter.Node, scope: Scope) -> Symbol | None:
        """
        The catalog symbol a name refers to, if it is not bound locally:
        `identifier`, `type_identifier`, `qualified_identifier` and template
        names (their arguments are walked separately).
        """
        if node.type in ("template_function", "template_type"):
            name_node = node.child_by_field_name("name")
            return None if name_node is None else self.resolve(name_node, scope)
        if node.type == "qualified_identifier":
            parts = qualified_name(self.data, node).split("::")
            absolute = node.child_by_field_name("scope") is None
            return self.resolve_name(parts, scope, absolute)
        spans = self.own_functions.get(self.text(node), ())
        offset = node.start_byte + self.offset[0]
        if any(start <= offset < end for start, end in spans):
            return None
        return self.resolve_name([self.text(node)], scope, False)

    def resolve_name(
        self, parts: list[str], scope: Scope, absolute: bool
    ) -> Symbol | None:
        """
        Resolves a name given by its components, with C++ lookup:
        - an unqualified name bound in a scope is that binding: a `Symbol`
          (`using`, an alias of a catalog type) or a local name;
        - a qualified name whose first component is bound to a namespace
          alias or a catalog symbol continues from that name;
        - otherwise the name is looked up in the enclosing namespaces and
          those named by `using namespace` (`candidates`), or only globally
          after a leading `::`;
        - failing that, `T::member` is a member that the catalog type `T`
          inherits, e.g. a static method declared on a base class.
        """
        binding = None if absolute else scope.lookup(parts[0])
        if isinstance(binding, (Namespace, Symbol)) and len(parts) > 1:
            names = ["::".join([binding.name, *parts[1:]])]
        elif isinstance(binding, Symbol):
            return binding
        elif binding is not None:
            return None
        elif absolute:
            names = ["::".join(parts)]
        else:
            names = self.candidates("::".join(parts), scope)
        for name in names:
            if self.declared(name):
                return Symbol(name, self.modules)
        if len(parts) > 1:
            owner = self.resolve_name(parts[:-1], scope, absolute)
            if owner is not None and self.catalog.is_type(owner):
                return find_member(self.catalog, owner, parts[-1], "::")
        return None

    def candidates(self, name: str, scope: Scope) -> list[str]:
        """
        The full names an unqualified or relative name may have, in lookup
        order: from the innermost scope outward, in each namespace a scope
        opens (and the namespaces around it) and each namespace a `using
        namespace` in it names; then the name itself.
        """
        found: dict[str, None] = {}
        current: Scope | None = scope
        while current is not None:
            if namespace := self.namespaces.get(current):
                # `namespace A::B {` opens A::B inside A.
                components = namespace.split("::")
                for length in range(len(components), 0, -1):
                    found["::".join([*components[:length], name])] = None
            for directive in self.directives.get(current.identity, ()):
                found[f"{directive}::{name}"] = None
            current = current.parent
        found[name] = None
        return list(found)

    def record(
        self,
        symbol: Symbol,
        node: tree_sitter.Node,
        receiver: SiteValue | None = None,
    ) -> None:
        """Records a site at `node`, which then has the site's value."""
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
        self.produced[_key(node)] = SiteValue(len(self.sites) - 1)

    def arguments(
        self,
        site: int,
        values: list[Argument | None],
        *,
        null_arguments: tuple[int, ...] = (),
    ) -> None:
        """Records the known values of the arguments of site number `site`."""
        while values and values[-1] is None:
            values.pop()
        self.sites[site] = dataclasses.replace(
            self.sites[site],
            arguments=tuple(values),
            null_arguments=null_arguments,
            syntax=Syntax.CALL,
        )

    def construct(self, site: int) -> None:
        """Marks site number `site` as a construction of the type it names."""
        self.sites[site] = dataclasses.replace(self.sites[site], construction=True)

    def known(self, node: tree_sitter.Node, scope: Scope) -> Argument | None:
        """
        The value of the expression `node`, already walked, if it is known:
        a literal, a site's value, a set of flags, or a name bound to a known
        value, also in parentheses or behind `&` or `*`, and a site's value or
        a set of flags cast.
        """
        while True:
            if (site := self.produced.get(_key(node))) is not None:
                return site
            kind = node.type
            if kind in ("parenthesized_expression", "pointer_expression"):
                argument = node.child_by_field_name("argument")
                children = [c for c in node.named_children if c.type != "comment"]
                if argument is None and len(children) != 1:
                    return None
                node = argument or children[0]
            elif kind == "cast_expression":
                # A cast can change a number, `(unsigned char)1024`: only
                # sites keep their value.
                value = node.child_by_field_name("value")
                if value is None:
                    return None
                known = self.known(value, scope)
                return known if isinstance(known, SiteValue | ArrayValue) else None
            else:
                break
        if kind == "binary_expression" and node.end_byte - node.start_byte < 512:
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            operator = node.child_by_field_name("operator")
            if left and right and operator:
                a = self.known(left, scope)
                b = self.known(right, scope)
                if (
                    isinstance(a, Literal)
                    and isinstance(a.value, int)
                    and isinstance(b, Literal)
                    and isinstance(b.value, int)
                ):
                    # Restrict arithmetic to results shared by signed and
                    # unsigned operands, even when a typedef hides signedness.
                    if min(a.value, b.value) < 0 or (
                        operator.type == "-" and a.value < b.value
                    ):
                        return None
                    return arithmetic(a, operator.type, b, 32767)
        if kind == "conditional_expression" and node.end_byte - node.start_byte < 512:
            yes = node.child_by_field_name("consequence")
            no = node.child_by_field_name("alternative")
            if yes and no:
                value = self.known(yes, scope)
                if value == self.known(no, scope):
                    return value
        if kind == "call_expression":
            function = node.child_by_field_name("function")
            arguments = node.child_by_field_name("arguments")
            if (
                function
                and function.type == "identifier"
                and arguments
                and not arguments.named_child_count
            ):
                binding = scope.lookup(self.text(function))
                if isinstance(binding, LocalFunction):
                    return binding.literal
        if kind == "number_literal":
            number = c_int(self.text(node))
            return None if number is None else Literal(number)
        if kind in ("string_literal", "concatenated_string"):
            text = _c_string(node, self.data)
            if text is None or len(text) > MAX_LITERAL:
                return None
            return Literal(text)
        if kind == "identifier":
            binding = scope.lookup(self.text(node))
            if isinstance(binding, Value):
                return binding.known
        if kind == "binary_expression":
            return self.flags(node, scope)
        return None

    def flags(self, node: tree_sitter.Node, scope: Scope) -> ArrayValue | None:
        """
        The set of flags `a | b | …` that `node` is, if one of them is a
        library constant: the known value of each, None where not known.
        Other operations, also on one of the flags (`a | b << 1`), and sets of
        numbers alone (`1 | 2`), are not known.
        """
        items: list[Argument | None] = []
        # Sets are thousands long in generated code: read them with a stack.
        pending = [node]
        while pending:
            current = pending.pop()
            inner = _flag_operand(current)
            if inner.type == "binary_expression":
                operator = inner.child_by_field_name("operator")
                left = inner.child_by_field_name("left")
                right = inner.child_by_field_name("right")
                if operator is None or operator.type != "|" or not (left and right):
                    return None
                pending += (right, left)
                continue
            known = self.known(current, scope)
            if isinstance(known, ArrayValue):
                items.extend(known.items)
            else:
                items.append(known)
            if len(items) > MAX_ITEMS:
                return None
        if not any(isinstance(i, SiteValue) for i in items):
            return None
        return ArrayValue(tuple(items))


def _flag_operand(node: tree_sitter.Node) -> tree_sitter.Node:
    """`node` without the parentheses and casts around it."""
    while True:
        if node.type == "parenthesized_expression":
            children = [c for c in node.named_children if c.type != "comment"]
            if len(children) != 1:
                return node
            node = children[0]
        elif node.type == "cast_expression":
            value = node.child_by_field_name("value")
            if value is None:
                return node
            node = value
        else:
            return node


# Statements that hold other statements and expressions in one scope.
STATEMENT_CONTAINERS = frozenset(
    {
        "translation_unit",
        "return_statement",
        "case_statement",
        "break_statement",
        "continue_statement",
        "preproc_else",
        "linkage_specification",
        "declaration_list",
        "ERROR",
        "else_clause",
        "condition_clause",
        "attributed_statement",
        "seh_try_statement",
        "seh_except_clause",
        "seh_finally_clause",
        "try_statement",
        "throw_statement",
        "co_return_statement",
    }
)
STATEMENTS = (
    STATEMENT_CONTAINERS
    | SCOPES
    | frozenset(
        {
            "declaration",
            "function_definition",
            "if_statement",
            "expression_statement",
            "labeled_statement",
            "goto_statement",
            "preproc_def",
            "preproc_function_def",
            *PREPROCESSOR_TESTS,
        }
    )
)


CONTAINERS = STATEMENT_CONTAINERS | {
    "compound_statement",
    "labeled_statement",
    "catch_clause",
    *PREPROCESSOR_TESTS,
}
FLOW_BOUNDARIES = (
    EXITS
    | SCOPES
    | {"if_statement", "labeled_statement", "try_statement", *PREPROCESSOR_TESTS}
)

# Type expressions in expression position: casts, `sizeof`, compound
# literals, `new`, template arguments.
SPECIFIERS = frozenset(
    {"struct_specifier", "union_specifier", "enum_specifier", "class_specifier"}
)
NAMED_TYPES = frozenset({"type_identifier", "qualified_identifier", "template_type"})
TYPE_NODES = SPECIFIERS | frozenset(
    {"type_descriptor", "type_identifier", "template_type", "macro_type_specifier"}
)
# Declarator nodes whose parts can hold parameter lists and array sizes.
DECLARATOR_PARTS = frozenset(
    {
        "pointer_declarator",
        "parenthesized_declarator",
        "attributed_declarator",
        "reference_declarator",
        "function_declarator",
        "array_declarator",
        "init_declarator",
        "abstract_pointer_declarator",
        "abstract_function_declarator",
        "abstract_array_declarator",
        "abstract_parenthesized_declarator",
        "abstract_reference_declarator",
        "lambda_declarator",
    }
)


def operands(node: tree_sitter.Node) -> list[tree_sitter.Node]:
    """The operands of a chain of binary or comma expressions, in order."""
    found: list[tree_sitter.Node] = []
    pending = [node]
    while pending:
        current = pending.pop()
        if current.type in CHAINS:
            pending.extend(reversed(current.named_children))
        else:
            found.append(current)
    return found


def branches(node: tree_sitter.Node) -> list[tree_sitter.Node]:
    """The children of a preprocessor conditional other than its test."""
    tests = {
        child
        for field in PREPROCESSOR_TESTS[node.type]
        if (child := node.child_by_field_name(field)) is not None
    }
    return [child for child in node.named_children if child not in tests]


def class_members(body: tree_sitter.Node) -> list[tree_sitter.Node]:
    """
    The members of a class or enum body in order, also those inside the
    branches of `#if` and `#ifdef`.
    """
    found: list[tree_sitter.Node] = []
    pending = list(reversed(body.named_children))
    while pending:
        member = pending.pop()
        if member.type in PREPROCESSOR_TESTS:
            pending.extend(reversed(branches(member)))
        elif member.type == "preproc_else":
            pending.extend(reversed(member.named_children))
        else:
            found.append(member)
    return found


def _blank(match: re.Match[bytes]) -> bytes:
    """
    Replaces a match with a name that names nothing, `_` and spaces,
    keeping its newlines, so that what follows stays in place.
    """
    return b"_" + re.sub(rb"[^\n]", b" ", match.group()[1:])


def _position(call: tuple[int, str, Call]) -> int:
    return call[0]


def _minimum_width(words: list[str], target: str) -> int | None:
    if "char" in words:
        return 8
    if "short" in words or target in (
        "int",
        "unsigned",
        "unsigned int",
        "signed int",
    ):
        return 16
    if "long" in words:
        return 64 if words.count("long") == 2 else 32
    return None


def _converted(value: Argument | None, target: str) -> Argument | None:
    """Keep only integer assignments representable on every target."""
    if not isinstance(value, Literal) or not isinstance(value.value, int):
        return value
    fixed = re.fullmatch(r"(?:std::)?(u?)int(8|16|32|64)_t", target)
    if fixed:
        modulus = 1 << int(fixed[2])
        if fixed[1]:
            return Literal(value.value % modulus)
        return value if -(modulus // 2) <= value.value < modulus // 2 else None
    words = target.split()
    if "bool" in words or "_Bool" in words:
        return None
    bits = _minimum_width(words, target)
    if bits is None:
        return value
    if "unsigned" in words:
        return value if 0 <= value.value < 1 << bits else None
    limit = 1 << (bits - 1)
    return value if -limit < value.value < limit else None


def _key(node: tree_sitter.Node) -> NodeKey:
    return (node.start_byte, node.end_byte, node.type)


def _c_string(node: tree_sitter.Node, data: bytes) -> str | None:
    """
    The value of a string literal, wide ones included, or of adjacent ones;
    None for parts that are not literals and for escapes and bytes that
    `c_string` does not read.
    """
    parts = node.named_children if node.type == "concatenated_string" else [node]
    if any(part.type != "string_literal" for part in parts):
        return None
    return c_string([node_text(data, part) for part in parts])
