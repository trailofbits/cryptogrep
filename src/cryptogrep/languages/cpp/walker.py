"""The C/C++ walker: which references in a file are uses of catalog symbols."""

from __future__ import annotations

import tree_sitter

from ...catalog import Catalog
from ...model import Location, SourceFile, Symbol, UsageSite
from ...plugin import Parsed
from ...scopes import LocalFunction, Scope, Type, Value
from ...treesitter import node_text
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
        "preproc_def",
        "preproc_function_def",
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
    ) -> None:
        self.file = file
        self.data = parsed.data
        self.grammar = parsed.grammar
        self.catalog = catalog
        self.modules = modules
        self.sites: list[UsageSite] = []
        # Whether the catalog declares a name under `modules`, by name.
        self._declared: dict[str, bool] = {}

    def text(self, node: tree_sitter.Node) -> str:
        return node_text(self.data, node)

    def translation_unit(self, root: tree_sitter.Node) -> None:
        self.walk(root, Scope())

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
                scope.bind(self.text(name), Value(None))

    def declaration(self, node: tree_sitter.Node, scope: Scope) -> None:
        for declarator in node.children_by_field_name("declarator"):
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
            self.declarator_expressions(target, scope)
            name = declared_name(target)
            if name is not None:
                scope.bind(self.text(name), Value(None))

    def declarator_expressions(
        self, declarator: tree_sitter.Node | None, scope: Scope
    ) -> None:
        """Evaluates array sizes in a declarator: `md[SHA256_DIGEST_LENGTH]`."""
        while declarator is not None:
            if declarator.type == "array_declarator":
                size = declarator.child_by_field_name("size")
                if size is not None:
                    self.evaluate(size, scope)
            declarator = declarator.child_by_field_name("declarator")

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
        if node.type == "identifier":
            name = self.text(node)
            binding = scope.lookup(name)
            if isinstance(binding, Symbol):
                return binding
            if binding is not None:
                return None
        elif node.type == "template_function":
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
                location=Location.from_node(self.file, self.data, node),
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
            *PREPROCESSOR_TESTS,
        }
    )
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
