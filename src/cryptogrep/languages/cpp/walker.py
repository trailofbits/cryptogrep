"""The C/C++ walker: which references in a file are uses of catalog symbols."""

from __future__ import annotations

import bisect
import re

import tree_sitter

from ...catalog import Catalog
from ...model import Location, SourceFile, Symbol, UsageSite
from ...plugin import Parsed
from ...scopes import LocalFunction, LocalType, Scope, Type, Value
from ...treesitter import Grammar, node_text
from .names import declared_name, function_name, inner, qualified_name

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


class Walker:
    """
    Walks one C or C++ file in source order and records a usage site for
    each reference to a catalog symbol: an identifier in an expression that
    is not bound in a block, parameter or class scope and whose name the
    catalog declares under the file's included headers is a site, called or
    not (`sk_X509_pop_free(chain, X509_free)` reports both). Function
    declarations at file scope do not shadow catalog names: in C, a
    function with a library function's name is that function.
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
        # Whether the catalog declares a name under `modules`, by name.
        self._declared: dict[str, bool] = {}

    def text(self, node: tree_sitter.Node) -> str:
        return node_text(self.data, node)

    def translation_unit(self, root: tree_sitter.Node) -> None:
        self.file_scope = Scope()
        self.walk(root, self.file_scope)

    def reparse(self, start: int, end: int) -> tuple[Walker, tree_sitter.Node]:
        """
        Parses `data[start:end]` on its own, as a statement, and returns a
        walker over it that records sites with this walker, at their places
        in the file, and the syntax tree.
        """
        line_start = self.data.rfind(b"\n", 0, start) + 1
        column = start - line_start
        buffer = b" " * column + self.data[start:end] + b";"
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
        walker.file_data = self.file_data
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
        """Walks the statements and declarations in `node`."""
        kind = node.type
        if kind in SKIPPED:
            return
        if kind == "function_definition":
            self.function(node, scope)
        elif kind == "declaration":
            self.declaration(node, scope)
        elif kind == "type_definition":
            self.type_definition(node, scope)
        elif kind in ("preproc_def", "preproc_function_def"):
            self.macro(node)
        elif kind == "if_statement":
            self.if_statement(node, scope)
        elif kind in PREPROCESSOR_TESTS:
            tests = {
                child
                for field in PREPROCESSOR_TESTS[kind]
                if (child := node.child_by_field_name(field)) is not None
            }
            for child in node.named_children:
                if child not in tests:
                    self.walk(child, scope)
        elif kind == "expression_statement":
            for child in node.named_children:
                self.evaluate(child, scope)
        elif kind == "lambda_expression":
            self.lambda_expression(node, scope)
        elif kind in SCOPES:
            inner_scope = Scope(scope)
            for child in node.named_children:
                self.walk(child, inner_scope)
        elif kind in ("labeled_statement", "goto_statement"):
            for child in node.named_children:
                if child.type != "statement_identifier":
                    self.walk(child, scope)
        elif kind in STATEMENT_CONTAINERS:
            for child in node.named_children:
                self.walk(child, scope)
        else:
            self.evaluate(node, scope)

    def macro(self, node: tree_sitter.Node) -> None:
        """
        The body of a `#define`, parsed as code: the calls and other
        references in it are uses, reported where they are written. Its
        parameters are local names; uses of macros are not expanded.
        """
        value = node.child_by_field_name("value")
        if value is None:
            return
        scope = Scope(self.file_scope)
        parameters = node.child_by_field_name("parameters")
        for parameter in parameters.named_children if parameters else []:
            if parameter.type == "identifier":
                scope.bind(self.text(parameter), Value(None))
        walker, root = self.reparse(value.start_byte, value.end_byte)
        for child in root.named_children:
            walker.walk(child, scope)

    def if_statement(self, node: tree_sitter.Node, scope: Scope) -> None:
        """An `if` and its `else if` chain, which can be thousands long."""
        current: tree_sitter.Node | None = node
        while current is not None and current.type == "if_statement":
            branch = Scope(scope)
            alternative = current.child_by_field_name("alternative")
            for child in current.named_children:
                if child != alternative:
                    self.walk(child, branch)
            current = None
            if alternative is not None:
                rest = alternative.named_children
                if len(rest) == 1 and rest[0].type == "if_statement":
                    current = rest[0]
                else:
                    for child in rest:
                        self.walk(child, Scope(scope))

    def function(self, node: tree_sitter.Node, scope: Scope) -> None:
        declarator = node.child_by_field_name("declarator")
        body_scope = Scope(scope)
        result = node.child_by_field_name("type")
        if result is not None:
            self.reference(result, scope)
        self.declarator_types(declarator, scope)
        self.parameters(declarator, body_scope)
        name = function_name(declarator)
        if name is not None and name.type == "identifier":
            self.declare_function(self.text(name), scope)
        for child in node.named_children:
            if child.type == "declaration":
                # K&R parameter declarations.
                self.declaration(child, body_scope)
            elif child == node.child_by_field_name("body"):
                for statement in child.named_children:
                    self.walk(statement, body_scope)

    def lambda_expression(self, node: tree_sitter.Node, scope: Scope) -> None:
        """A lambda's body sees the enclosing scope and its parameters."""
        body_scope = Scope(scope)
        declarator = node.child_by_field_name("declarator")
        if declarator is not None:
            self.declarator_types(declarator, scope)
            self.parameters(declarator, body_scope)
        body = node.child_by_field_name("body")
        if body is not None:
            for statement in body.named_children:
                self.walk(statement, body_scope)

    def declare_function(self, name: str, scope: Scope) -> None:
        """
        A function declared at file scope: it does not shadow a catalog name
        (it is that function); a function the catalog does not declare is a
        local function.
        """
        if scope.parent is None and not self.declared(name):
            scope.bind(name, LocalFunction(()))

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
        for declarator in node.children_by_field_name("declarator"):
            self.declarator_types(declarator, scope)
            if (name := function_name(declarator)) is not None:
                # A function declaration, at file scope or in a block.
                if scope.parent is None:
                    self.declare_function(self.text(name), scope)
                else:
                    scope.bind(self.text(name), LocalFunction(()))
                continue
            # A declaration in a condition, `if (auto x = f())`, has a value.
            value = node.child_by_field_name("value")
            target = declarator
            if declarator.type == "init_declarator":
                value = declarator.child_by_field_name("value")
                target = declarator.child_by_field_name("declarator")
            if value is not None:
                self.evaluate(value, scope)
            name = declared_name(target)
            if name is not None:
                scope.bind(self.text(name), Value(self.type_of(type_node, scope)))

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
        """Walks the expression `node`, recording sites, and returns its type."""
        kind = node.type
        if kind in SKIPPED:
            return None
        if kind == "identifier":
            symbol = self.resolve(node, scope)
            if symbol is not None:
                self.record(symbol, node)
            return None
        if kind in ("qualified_identifier", "template_function"):
            symbol = self.resolve(node, scope)
            if symbol is not None:
                self.record(symbol, node)
            self.template_arguments(node, scope)
            return None
        if kind in TYPE_NODES:
            self.reference(node, scope)
            return self.type_of(node, scope)
        if kind in CHAINS:
            for operand in operands(node):
                self.evaluate(operand, scope)
            return None
        if kind == "field_expression":
            argument = node.child_by_field_name("argument")
            if argument is not None:
                self.evaluate(argument, scope)
            return None
        if kind == "initializer_pair":
            value = node.child_by_field_name("value")
            if value is not None:
                self.evaluate(value, scope)
            return None
        if kind in ("declaration", "function_definition") or kind in SCOPES:
            # Statements inside expressions: GNU statement expressions,
            # lambdas, and what tree-sitter recovers inside `ERROR` nodes.
            self.walk(node, scope)
            return None
        if kind == "enumerator":
            value = node.child_by_field_name("value")
            if value is not None:
                self.evaluate(value, scope)
            name = node.child_by_field_name("name")
            if name is not None:
                scope.bind(self.text(name), Value(None))
            return None
        for child in node.named_children:
            if child.type in STATEMENTS:
                self.walk(child, scope)
            else:
                self.evaluate(child, scope)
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
        """A struct, union, class or enum: its bases and members' types."""
        name = node.child_by_field_name("name")
        body = node.child_by_field_name("body")
        if self.grammar == "cpp" and name is not None and body is not None:
            # In C++, a class name is a type name.
            scope.bind(qualified_name(self.data, name), LocalType(self.text(name)))
        for child in node.named_children:
            if child.type == "base_class_clause":
                for base in child.named_children:
                    if base.type != "access_specifier":
                        self.reference(base, scope)
        if body is None:
            return
        for member in body.named_children:
            if member.type == "enumerator":
                self.evaluate(member, scope)
            elif member.type == "field_declaration":
                type_node = member.child_by_field_name("type")
                if type_node is not None:
                    self.reference(type_node, scope)
                for declarator in member.children_by_field_name("declarator"):
                    self.declarator_types(declarator, scope)
                default = member.child_by_field_name("default_value")
                if default is not None:
                    self.evaluate(default, scope)
            elif member.type not in ("access_specifier", "field_identifier"):
                self.walk(member, scope)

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
        """The catalog symbol a name refers to, if it is not bound locally."""
        if node.type in ("identifier", "type_identifier"):
            name = self.text(node)
            binding = scope.lookup(name)
            if isinstance(binding, Symbol):
                return binding
            if binding is not None:
                return None
        elif node.type in ("template_function", "template_type"):
            name_node = node.child_by_field_name("name")
            if name_node is None:
                return None
            return self.resolve(name_node, scope)
        else:
            name = qualified_name(self.data, node)
        return Symbol(name, self.modules) if self.declared(name) else None

    def record(self, symbol: Symbol, node: tree_sitter.Node) -> None:
        self.sites.append(
            UsageSite(
                target=symbol,
                text=self.text(node),
                location=Location.from_node(
                    self.file, self.file_data, node, self.offset
                ),
            )
        )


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
