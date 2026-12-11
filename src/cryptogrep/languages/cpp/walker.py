"""The C/C++ walker: which references in a file are uses of catalog symbols."""

from __future__ import annotations

import bisect
import dataclasses
import re
from collections.abc import Generator
from dataclasses import dataclass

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
    UsageSite,
)
from ...plugin import Parsed
from ...scopes import (
    LocalFunction,
    LocalType,
    Namespace,
    Scope,
    Type,
    Value,
    find_member,
)
from ...treesitter import Grammar, matches, node_text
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


@dataclass(eq=False)
class Pointer(LocalType):
    """
    A smart pointer: `->` and `*` reach the pointee, `.get()` and
    `.release()` return it; its other members are unknown.
    """

    pointee: Type | None = None


# Casts whose result has the type of their template argument.
CASTS = frozenset({"static_cast", "dynamic_cast", "reinterpret_cast", "const_cast"})

# Names that are assigned, incremented or decremented, have their address
# taken or a reference bound to them, and macros and their `#undef`s: locals
# with these names carry no known value in their function, and macros
# defined more than once or undefined carry none at all.
ASSIGNED = """
(assignment_expression left: (identifier) @assigned)
(update_expression argument: (identifier) @assigned)
(pointer_expression operator: "&" argument: (identifier) @assigned)
(preproc_def name: (identifier) @macro)
(preproc_call
  directive: (preproc_directive) @directive
  argument: (preproc_arg) @argument)
"""
REFERENCES = """
(init_declarator
  declarator: (reference_declarator)
  value: (identifier) @assigned)
"""
_ASSIGNED_QUERIES: dict[str, tree_sitter.Query] = {}
# The evaluation of an expression: yields subexpressions, receives their
# types and returns the expression's type (`Walker.evaluate`).
Expression = Generator[tree_sitter.Node, Type | None, Type | None]
# A node's identity within one syntax tree.
NodeKey = tuple[int, int, str]
# C's simple escape sequences.
ESCAPES = {
    "a": 7,
    "b": 8,
    "f": 12,
    "n": 10,
    "r": 13,
    "t": 9,
    "v": 11,
    "\\": 92,
    "'": 39,
    '"': 34,
    "?": 63,
}
# A feature test in a macro body, with line continuations.
FEATURE_TEST = re.compile(
    rb"\bdefined(?:\s|\\\n)*(?:\((?:\s|\\\n)*\w+(?:\s|\\\n)*\)|\w+)"
)
# Parameter "types" that show a declaration is a construction misparsed as
# a function declaration: `T x(a, true, new U())`.
NOT_TYPES = frozenset({"new", "true", "false", "nullptr", "this", "NULL"})


class Walker:
    """
    Walks one C or C++ file in source order and records a usage site for
    each reference to a catalog symbol: an identifier in an expression that
    is not bound in a block, parameter or class scope and whose name the
    catalog declares under the file's included headers is a site, called or
    not (`sk_X509_pop_free(chain, X509_free)` reports both). Function
    declarations do not shadow catalog names: in C, a function with a
    library function's name is that function.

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
        parser: Grammar,
    ) -> None:
        self.file = file
        self.data = parsed.data
        self.grammar = parsed.grammar
        self.parser = parser
        self.catalog = catalog
        self.modules = modules
        self.sites: list[UsageSite] = []
        # The file's contents, and where `data` starts in them: a walker
        # over a part of the file that was parsed again (`reparse`) records
        # sites at their places in the file.
        self.file_data = parsed.data
        self.offset = (0, 0)
        self._newlines: list[int] | None = None
        # The full name of the namespace each scope opens, and the
        # namespaces that `using namespace` names in each scope.
        self.namespaces: dict[Scope, str] = {}
        self.directives: dict[Scope, list[str]] = {}
        # The classes declared in the file, by full name.
        self.classes: dict[str, LocalType] = {}
        # Whether the catalog declares a name under `modules`, by name.
        self._declared: dict[str, bool] = {}
        # The site whose value each expression of this walker's tree is.
        self.produced: dict[NodeKey, SiteValue] = {}
        # Where names are assigned in the file, by position; macros that
        # are defined more than once or undefined.
        self.assigned: list[tuple[int, str]] = []
        self.redefined: frozenset[str] = frozenset()
        # The names that are assigned in the function being walked (None
        # outside functions): locals with these names have no known value.
        self.unstable: frozenset[str] | None = None

    def text(self, node: tree_sitter.Node) -> str:
        return node_text(self.data, node)

    def translation_unit(self, root: tree_sitter.Node) -> None:
        self.file_scope = Scope()
        self.find_assignments(root)
        self.walk(root, self.file_scope)

    def find_assignments(self, root: tree_sitter.Node) -> None:
        query = _ASSIGNED_QUERIES.get(self.grammar)
        if query is None:
            source = ASSIGNED + (REFERENCES if self.grammar == "cpp" else "")
            query = _ASSIGNED_QUERIES[self.grammar] = self.parser.query(source)
        macros: dict[str, int] = {}
        redefined: set[str] = set()
        for capture in matches(query, root):
            for node in capture.get("assigned", []):
                self.assigned.append((node.start_byte, self.text(node)))
            for node in capture.get("macro", []):
                name = self.text(node)
                macros[name] = macros.get(name, 0) + 1
                if macros[name] > 1:
                    redefined.add(name)
            if "directive" in capture and "argument" in capture:
                if self.text(capture["directive"][0]) == "#undef":
                    redefined.add(self.text(capture["argument"][0]).strip())
        self.assigned.sort()
        self.redefined = frozenset(redefined)

    def assigned_in(self, node: tree_sitter.Node) -> frozenset[str]:
        """The names assigned anywhere in `node`, nested lambdas included."""
        start = bisect.bisect_left(self.assigned, (node.start_byte, ""))
        end = bisect.bisect_left(self.assigned, (node.end_byte, ""))
        return frozenset(name for _, name in self.assigned[start:end])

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
            self.parser,
        )
        walker.sites = self.sites
        walker._declared = self._declared
        walker.file_scope = self.file_scope
        walker.namespaces = self.namespaces
        walker.directives = self.directives
        walker.classes = self.classes
        walker.file_data = self.file_data
        walker.redefined = self.redefined
        walker.unstable = self.unstable
        shift, rows = self.offset
        walker.offset = (shift + line_start, rows + self.row(start))
        return walker, tree.root_node

    def row(self, offset: int) -> int:
        """The line of a byte offset in `data`, counting from 0."""
        if self._newlines is None:
            self._newlines = [m.start() for m in re.finditer(b"\n", self.data)]
        return bisect.bisect_left(self._newlines, offset)

    # Statements and declarations.

    def walk(self, node: tree_sitter.Node, scope: Scope) -> None:
        """
        Walks the statements and declarations in `node`. Generated code
        nests blocks, `if`s and `#elif`s deeper than recursion allows, so
        nested statements are walked from a stack, in source order.
        """
        pending = [(node, scope)]
        while pending:
            current, current_scope = pending.pop()
            pending.extend(reversed(self.statement(current, current_scope)))

    def statement(
        self, node: tree_sitter.Node, scope: Scope
    ) -> list[tuple[tree_sitter.Node, Scope]]:
        """
        Walks one statement or declaration, and returns the statements
        nested in it that are still to be walked, with their scopes.
        """
        kind = node.type
        if kind in SKIPPED:
            return []
        if kind == "function_definition":
            self.function(node, scope)
        elif kind == "declaration":
            self.declaration(node, scope)
        elif kind == "type_definition":
            self.type_definition(node, scope)
        elif kind in ("preproc_def", "preproc_function_def"):
            self.macro(node)
        elif kind == "namespace_definition":
            self.namespace(node, scope)
        elif kind == "namespace_alias_definition":
            self.namespace_alias(node, scope)
        elif kind == "using_declaration":
            self.using(node, scope)
        elif kind == "alias_declaration":
            self.alias(node, scope)
        elif kind == "if_statement":
            return self.if_statement(node, scope)
        elif kind in PREPROCESSOR_TESTS:
            return [(child, scope) for child in branches(node)]
        elif kind == "expression_statement":
            for child in node.named_children:
                self.evaluate(child, scope)
        elif kind == "lambda_expression":
            self.lambda_expression(node, scope)
        elif kind in SCOPES:
            inner_scope = Scope(scope)
            return [(child, inner_scope) for child in node.named_children]
        elif kind in ("labeled_statement", "goto_statement"):
            return [
                (child, scope)
                for child in node.named_children
                if child.type != "statement_identifier"
            ]
        elif kind in STATEMENT_CONTAINERS:
            return [(child, scope) for child in node.named_children]
        else:
            self.evaluate(node, scope)
        return []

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
            self.directives.setdefault(scope, []).append(name)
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
            branch = Scope(scope)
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
                    current = rest[0]
                else:
                    else_scope = Scope(scope)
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
        if name is not None and name.type == "identifier" and owner is None:
            results = self.results(result, declarator, scope)
            self.declare_function(self.text(name), scope, results)
        outer = self.unstable
        body = node.child_by_field_name("body")
        if body is not None:
            self.unstable = (outer or frozenset()) | self.assigned_in(body)
        for child in node.named_children:
            if child.type == "declaration":
                # K&R parameter declarations.
                self.declaration(child, body_scope)
            elif child == body:
                for statement in child.named_children:
                    self.walk(statement, body_scope)
        self.unstable = outer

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
            outer = self.unstable
            self.unstable = (outer or frozenset()) | self.assigned_in(body)
            for statement in body.named_children:
                self.walk(statement, body_scope)
            self.unstable = outer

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
                name = declared_name(declarator)
                if name is not None:
                    known = self.stable(self.text(name), constructed, False)
                    scope.bind(self.text(name), Value(declared, known))
                continue
            self.declarator_types(declarator, scope)
            if (name := function_name(declarator)) is not None:
                # A function declaration, at file scope or in a block.
                results = self.results(type_node, declarator, scope)
                self.declare_function(self.text(name), scope, results)
                continue
            # A declaration in a condition, `if (auto x = f())`, has a value.
            value = node.child_by_field_name("value")
            target = declarator
            if declarator.type == "init_declarator":
                value = declarator.child_by_field_name("value")
                target = declarator.child_by_field_name("declarator")
            value_type = self.evaluate(value, scope) if value is not None else None
            name = declared_name(target)
            if name is not None:
                auto = (
                    type_node is not None
                    and type_node.type == "placeholder_type_specifier"
                )
                known = self.initial(value, declared, constructed, scope)
                # `const char name[] = "..."` is constant; `const T *p` is not.
                constant_object = (
                    constant
                    and target is not None
                    and (target.type in ("identifier", "array_declarator"))
                )
                known = self.stable(self.text(name), known, constant_object)
                scope.bind(
                    self.text(name), Value(value_type if auto else declared, known)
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
            return constructed
        if isinstance(declared, Pointer) and len(values) == 1:
            return self.known(values[0], scope)
        return None

    def stable(
        self, name: str, known: Argument | None, constant: bool
    ) -> Argument | None:
        """
        The known value a name declared with `known` keeps: a constant's,
        or a local's that its function never assigns. Other names outside
        functions have none.
        """
        if constant or (self.unstable is not None and name not in self.unstable):
            return known
        return None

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
        types of, and the generators are run from a stack.
        """
        stack = [self.expression(node, scope)]
        found: Type | None = None
        while stack:
            try:
                child = stack[-1].send(found)
            except StopIteration as stop:
                stack.pop()
                found = stop.value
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
            type_node = node.child_by_field_name("type")
            for child in node.named_children:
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
                self.produced[_key(node)] = site
            return self.type_of(type_node, scope)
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
        site = self.produced.get(_key(function)) if function is not None else None
        if site is not None:
            self.arguments(site.site, [self.known(v, scope) for v in values])
            self.produced[_key(node)] = site
        elif (
            function is not None
            and function.type == "template_function"
            and qualified_name(self.data, function) in CASTS
            and len(values) == 1
            and isinstance(cast := self.known(values[0], scope), SiteValue)
        ):
            self.produced[_key(node)] = cast
        return result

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
            for directive in self.directives.get(current, ()):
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
                target=symbol,
                text=self.text(node),
                location=Location.from_node(
                    self.file, self.file_data, node, self.offset
                ),
                receiver=receiver,
            )
        )
        self.produced[_key(node)] = SiteValue(len(self.sites) - 1)

    def arguments(self, site: int, values: list[Argument | None]) -> None:
        """Records the known values of the arguments of site number `site`."""
        while values and values[-1] is None:
            values.pop()
        if values:
            self.sites[site] = dataclasses.replace(
                self.sites[site], arguments=tuple(values)
            )

    def known(self, node: tree_sitter.Node, scope: Scope) -> Argument | None:
        """
        The value of the expression `node`, already walked, if it is known:
        a literal, a site's value, or a name bound to a known value, also in
        parentheses, behind `&` or `*`, or cast.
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
                value = node.child_by_field_name("value")
                if value is None:
                    return None
                node = value
            else:
                break
        if kind == "number_literal":
            number = _c_int(self.text(node))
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
        return None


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


def _key(node: tree_sitter.Node) -> NodeKey:
    return (node.start_byte, node.end_byte, node.type)


def _c_int(text: str) -> int | None:
    """
    The value of a C or C++ integer literal, with its sign: decimal, `0x`,
    `0b` or `0` octal, with `u`/`l`/`z` suffixes and `'` separators.
    """
    digits = text.replace("'", "")
    sign = -1 if digits.startswith("-") else 1
    digits = digits.lstrip("+-").rstrip("uUlLzZ")
    try:
        if len(digits) > 1 and digits[0] == "0" and digits[1].isdigit():
            return sign * int(digits, 8)
        if digits[:2] in ("0x", "0X") or digits[:2] in ("0b", "0B"):
            return sign * int(digits, 0)
        return sign * int(digits, 10)
    except ValueError:
        return None


def _c_string(node: tree_sitter.Node, data: bytes) -> str | None:
    """
    The value of a plain or `u8` string literal, or of adjacent ones; None
    for wide literals, parts that are not literals, escapes other than
    simple, octal and hexadecimal ones, and bytes that are not UTF-8 text.
    """
    parts = node.named_children if node.type == "concatenated_string" else [node]
    value = bytearray()
    for part in parts:
        if part.type != "string_literal":
            return None
        children = part.children
        if not children or node_text(data, children[0]) not in ('"', 'u8"'):
            return None
        for child in children[1:-1]:
            text = node_text(data, child)
            if child.type == "string_content":
                value += text.encode("utf-8")
            elif child.type != "escape_sequence":
                return None
            elif text[1] in ESCAPES:
                value.append(ESCAPES[text[1]])
            elif text[1] == "x":
                value.append(int(text[2:], 16) & 0xFF)
            elif text[1].isdigit():
                value.append(int(text[1:], 8) & 0xFF)
            else:
                return None
    try:
        return value.decode("utf-8")
    except UnicodeDecodeError:
        return None
