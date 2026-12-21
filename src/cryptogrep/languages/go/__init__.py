from __future__ import annotations

import bisect
import dataclasses
import functools
import re
from collections import defaultdict
from collections.abc import Callable, Generator
from pathlib import Path

import tree_sitter

from cryptogrep.treesitter import (
    Captures,
    Statement,
    Steps,
    matches,
    node_text,
    run_statements,
    unparenthesized,
)

from ...catalog import Catalog
from ...model import (
    MAX_LITERAL,
    Argument,
    Definition,
    FileScan,
    Literal,
    Location,
    SiteValue,
    SourceFile,
    Symbol,
    Syntax,
    TypeRef,
    UsageSite,
)
from ...plugin import LanguagePlugin
from ...scopes import (
    JumpGraph,
    JumpPaths,
    LocalFunction,
    LocalType,
    Module,
    Scope,
    Type,
    Value,
    arithmetic,
    find_member,
    names_between,
)

# Methods and fields are named `Type.Member`.
SEPARATOR = "."

# Nodes that open a new lexical scope.
CASES = {"expression_case", "default_case", "communication_case", "type_case"}
CONTROLS = {
    "for_statement",
    "expression_switch_statement",
    "select_statement",
    "type_switch_statement",
}
SCOPES = {"block", "if_statement"} | CASES | CONTROLS

# Type expressions that can appear where a value is expected, e.g. as the
# argument of `new` or `make`.
TYPES = {
    "array_type",
    "channel_type",
    "function_type",
    "generic_type",
    "implicit_length_array_type",
    "interface_type",
    "map_type",
    "pointer_type",
    "qualified_type",
    "slice_type",
    "struct_type",
}

Results = tuple[Type | None, ...]
# A node's identity within one syntax tree.
NodeKey = tuple[int, int, str]
# Go's simple escape sequences.
ESCAPES = {
    "a": "\a",
    "b": "\b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "v": "\v",
    "\\": "\\",
    '"': '"',
    "'": "'",
}


def default_package_name(import_path: str) -> str:
    """
    Returns the package name assumed for an import without an explicit
    name, following goimports' `ImportPathToAssumedName`: the last path
    element, or the one before it if the last is a major version (`v2`),
    without a `go-` prefix and cut at the first character that cannot
    appear in an identifier (`yaml.v3` -> `yaml`, `tink-go` -> `tink`).
    """
    parts = import_path.split("/")
    name = parts[-1]
    if re.fullmatch(r"v[0-9]+", name) and len(parts) > 1:
        name = parts[-2]
    name = name.removeprefix("go-")
    for i, char in enumerate(name):
        if not (char == "_" or char.isalpha() or char.isdecimal()):
            return name[:i]
    return name


class Plugin(LanguagePlugin):
    def scan_file(self, file: SourceFile, catalog: Catalog) -> FileScan:
        data, tree, _ = self.parse(file.path)
        captures = matches(self.queries["go"], tree.root_node)
        packages, dot_imports = self._imports(data, captures)
        scope = Scope()
        for name, paths in packages.items():
            scope.bind(name, Module(frozenset(paths)))
        walker = _Walker(file, data, catalog, frozenset(dot_imports), captures=captures)
        walker.source_file(tree.root_node, scope)
        return FileScan(walker.sites, {file.path: self.digest(data)})

    def definitions(
        self, path: Path, root: Path, grammar: str | None = None
    ) -> list[Definition]:
        """
        Exported functions, types, methods, fields, variables and constants
        outside tests and commands. The module is the directory relative to
        `root` (the library's module path is added by `build`).
        """
        if path.name.endswith("_test.go"):
            return []
        data, tree, _ = self.parse(path, grammar)
        captures = matches(self.queries["go"], tree.root_node)
        package = next(
            (node_text(data, c["package"][0]) for c in captures if "package" in c), ""
        )
        if package == "main":
            return []
        relative = path.parent.relative_to(root).as_posix()
        module = "" if relative == "." else relative
        packages, _ = self._imports(data, captures)
        return _Definitions(data, module, package, packages).source_file(tree.root_node)

    def module_files(self, root: Path, module: str) -> list[Path]:
        """The Go files of the package with import path `module` under `root`."""
        directory = root / module
        if not directory.is_dir():
            return []
        return sorted(
            path
            for path in directory.glob("*.go")
            if path.name.endswith(".go")
            and not path.name.endswith("_test.go")
            and path.is_file()
        )

    def _imports(
        self, data: bytes, captures: list[Captures]
    ) -> tuple[dict[str, set[str]], set[str]]:
        """Returns (package name -> import paths, dot-imported paths)."""
        packages: dict[str, set[str]] = defaultdict(set)
        dot_imports: set[str] = set()
        for capture in captures:
            if "import.path" not in capture:
                continue
            import_path = node_text(data, capture["import.path"][0]).strip('"`')
            if "import.alias" in capture:
                alias = node_text(data, capture["import.alias"][0])
            else:
                alias = default_package_name(import_path)
            if alias == ".":
                dot_imports.add(import_path)
            elif alias != "_":
                packages[alias].add(import_path)
        return packages, dot_imports


def _field(node: tree_sitter.Node, name: str) -> tree_sitter.Node | None:
    return node.child_by_field_name(name)


def _fields(node: tree_sitter.Node, name: str) -> list[tree_sitter.Node]:
    return node.children_by_field_name(name)


def _unwrap_type(node: tree_sitter.Node) -> tree_sitter.Node:
    """Strips pointers, parentheses and type arguments: `*T[K]` -> `T`."""
    while True:
        if node.type in ("pointer_type", "parenthesized_type"):
            node = node.named_children[0]
        elif node.type == "generic_type" and (inner := _field(node, "type")):
            node = inner
        else:
            return node


def _element_type(node: tree_sitter.Node) -> tree_sitter.Node | None:
    """The element type of a slice, array or map type, e.g. `[]tls.Certificate`."""
    if node.type in ("slice_type", "array_type", "implicit_length_array_type"):
        return _field(node, "element")
    if node.type == "map_type":
        return _field(node, "value")
    return None


def _assigned(data: bytes, captures: list[Captures]) -> list[tuple[int, str]]:
    """
    The names that are assigned, incremented, decremented or have their
    address taken, also in parentheses, and those declared with `:=` again
    in the same block, with where that happens, sorted by position.
    """
    found: list[tuple[int, str]] = []
    declared: set[tuple[int, str]] = set()
    for capture in captures:
        for node in capture.get("assigned", []):
            while node.type == "parenthesized_expression" and node.named_child_count:
                node = node.named_children[0]
            if node.type == "identifier":
                found.append((node.start_byte, node_text(data, node)))
        for node in capture.get("declared", []):
            name = node_text(data, node)
            declaration = node.parent.parent if node.parent else None
            block = declaration.parent if declaration else None
            key = (block.start_byte if block else -1, name)
            if key in declared:
                found.append((node.start_byte, name))
            declared.add(key)
    return sorted(found)


def _key(node: tree_sitter.Node) -> NodeKey:
    return (node.start_byte, node.end_byte, node.type)


def _go_int(text: str) -> int | None:
    """The value of a Go integer literal: decimal, `0x`, `0o`, `0b` or `0` octal."""
    digits = text.replace("_", "")
    try:
        if len(digits) > 1 and digits[0] == "0" and digits[1].isdigit():
            return int(digits, 8)
        return int(digits, 0)
    except ValueError:
        return None


def _go_string(node: tree_sitter.Node, data: bytes) -> str | None:
    """
    The value of a Go string literal, None if it holds bytes that are not
    UTF-8 text (`"\\xff"`).
    """
    text = node_text(data, node)
    if node.type == "raw_string_literal":
        return text[1:-1].replace("\r", "")
    value = bytearray()
    for child in node.children:
        part = node_text(data, child)
        if child.type == "escape_sequence":
            letter = part[1]
            if letter in ESCAPES:
                value += ESCAPES[letter].encode()
            elif letter in "uU":
                value += chr(int(part[2:], 16)).encode("utf-8", "surrogatepass")
            elif letter == "x":
                value.append(int(part[2:], 16))
            else:
                value.append(int(part[1:], 8) & 0xFF)
        elif child.type not in ('"',):
            value += part.encode("utf-8")
    try:
        return value.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _chained(node: tree_sitter.Node) -> tree_sitter.Node | None:
    """
    The expression that a call or selector is applied to: the function of
    `f(x)` or the operand of `x.name`.
    """
    if node.type == "call_expression":
        function = _field(node, "function")
        if function is not None:
            function = unparenthesized(function)
        return function
    return _field(node, "operand") if _field(node, "field") else None


class _Walker:
    """
    Walks one file in source order, tracking the types of local names, and
    records a usage site for each expression that names a catalog symbol:
    functions, types, methods, fields, variables and constants, whether
    called, read, written, set in a composite literal or named as a type.
    """

    def __init__(
        self,
        file: SourceFile,
        data: bytes,
        catalog: Catalog,
        dot_imports: frozenset[str],
        *,
        captures: list[Captures],
    ) -> None:
        self.file = file
        self.data = data
        self.catalog = catalog
        self.dot_imports = dot_imports
        self.sites: list[UsageSite] = []
        # Where names are assigned in the file, by position.
        self.assigned = _assigned(data, captures)
        self.jumps = JumpPaths()
        jumps = []
        for capture in captures:
            for label in capture.get("jump", []):
                jumps.append((self.label_key(label), label.start_byte))
            for label in capture.get("destination", []):
                self.jumps.labels[self.label_key(label)] = label.start_byte
        self.jumps.index(jumps)
        self.escapes = sorted(
            (node for match in captures for node in match.get("escape", ())),
            key=lambda node: node.start_byte,
        )
        # Names a pointer or a nested function may change later.
        self.unstable: frozenset[str] | None = None
        self.changed: frozenset[str] = frozenset()
        # The site whose value each expression is: the expression that
        # names a symbol, and a call of it.
        self.produced: dict[NodeKey, SiteValue] = {}
        self.literals: dict[NodeKey, Literal] = {}

    def label_key(self, label: tree_sitter.Node) -> tuple[int, str]:
        owner = label.parent
        while owner and owner.type not in (
            "function_declaration",
            "method_declaration",
            "func_literal",
        ):
            owner = owner.parent
        return (owner.start_byte if owner else -1, self.text(label))

    def text(self, node: tree_sitter.Node) -> str:
        return node_text(self.data, node)

    def source_file(self, root: tree_sitter.Node, scope: Scope) -> None:
        # Package-level names are visible in the whole file, whatever their
        # order: declare types, then functions, then evaluate variables, and
        # only then walk function bodies.
        declarations = root.named_children
        self.declare_types(
            [node for node in declarations if node.type == "type_declaration"], scope
        )
        for node in declarations:
            if node.type in ("function_declaration", "method_declaration"):
                self.declare_function(node, scope)
        for node in declarations:
            if node.type in ("var_declaration", "const_declaration"):
                self.evaluate(node, scope)
        for node in declarations:
            if node.type in ("function_declaration", "method_declaration"):
                self.function(node, scope)

    def declare_types(self, nodes: list[tree_sitter.Node], scope: Scope) -> None:
        specs = [
            spec
            for node in nodes
            for spec in node.named_children
            if spec.type in ("type_spec", "type_alias")
        ]
        # Bind every name first, so that fields can refer to later types.
        for spec in specs:
            name = _field(spec, "name")
            body = _field(spec, "type")
            if name is None or body is None:
                continue
            if body.type == "struct_type":
                scope.bind(self.text(name), LocalType(self.text(name)))
            elif isinstance(target := self.type_of(body, scope), Symbol):
                scope.bind(self.text(name), target)
        for spec in specs:
            name = _field(spec, "name")
            body = _field(spec, "type")
            if name is None or body is None:
                continue
            self.reference_type_parameters(spec, scope)
            self.reference(body, self.type_parameters(spec, scope))
            if body.type != "struct_type":
                continue
            local = scope.lookup(self.text(name))
            assert isinstance(local, LocalType)
            inner = self.type_parameters(spec, scope)
            for declaration in body.named_children[0].named_children:
                type_node = _field(declaration, "type")
                if declaration.type != "field_declaration" or type_node is None:
                    continue
                field_type = self.type_of(type_node, inner)
                names = _fields(declaration, "name")
                if not names:
                    # An embedded field, named after its type.
                    if field_type is not None:
                        local.embedded.append(field_type)
                    names = [_unwrap_type(type_node)]
                    if names[0].type == "qualified_type" and (
                        type_name := _field(names[0], "name")
                    ):
                        names = [type_name]
                for field_name in names:
                    local.fields[self.text(field_name)] = field_type

    def declare_function(self, node: tree_sitter.Node, scope: Scope) -> None:
        name = _field(node, "name")
        if name is None:
            return
        inner = self.type_parameters(node, scope)
        function = LocalFunction(self.results(_field(node, "result"), inner))
        if node.type == "function_declaration":
            literal = self.literal_return(node, scope)
            scope.bind(self.text(name), dataclasses.replace(function, literal=literal))
            return
        receiver = _field(node, "receiver")
        declarations = receiver.named_children if receiver else []
        if declarations and (type_node := _field(declarations[0], "type")):
            owner = self.type_of(type_node, scope)
            if isinstance(owner, LocalType):
                owner.methods[self.text(name)] = function

    def literal_return(self, node: tree_sitter.Node, scope: Scope) -> Literal | None:
        parameters = _field(node, "parameters")
        result = _field(node, "result")
        if (
            not parameters
            or parameters.named_child_count
            or not result
            or self.text(result) not in ("int", "string")
        ):
            return None
        current = _field(node, "body")
        for kind in ("block", "statement_list", "return_statement", "expression_list"):
            if not current or current.type != kind or current.named_child_count != 1:
                return None
            current = current.named_children[0]
        if current.type not in (
            "int_literal",
            "interpreted_string_literal",
            "raw_string_literal",
        ):
            return None
        value = self.known(current, scope)
        return value if isinstance(value, Literal) else None

    def results(self, node: tree_sitter.Node | None, scope: Scope) -> Results:
        if node is None:
            return ()
        if node.type != "parameter_list":
            return (self.type_of(node, scope),)
        results: list[Type | None] = []
        for declaration in node.named_children:
            type_node = _field(declaration, "type")
            result = self.type_of(type_node, scope) if type_node else None
            results += [result] * max(1, len(_fields(declaration, "name")))
        return tuple(results)

    def function(self, node: tree_sitter.Node, scope: Scope) -> None:
        """
        A function, method or function literal: binds its receiver,
        parameters and named results, then walks its body.
        """
        inner = self.type_parameters(node, scope)
        if node.type == "func_literal":
            inner.hide_changes(self.changed)
        self.reference_type_parameters(node, scope)
        # The names are bound in the body only, so the whole signature is
        # resolved first: in `func f(cipher int, b cipher.Block)`, `cipher`
        # is still the package.
        names: list[tuple[str, Value]] = []
        for parameters in ("receiver", "parameters", "result"):
            parameter_list = _field(node, parameters)
            if parameter_list and parameter_list.type == "parameter_list":
                names += self.parameters(parameter_list, inner)
            elif parameter_list:
                # A single result type: `func f() cipher.AEAD`.
                self.reference(parameter_list, inner)
        for name, value in names:
            inner.bind(name, value)
        if body := _field(node, "body"):
            outer = self.unstable
            changed = self.changed
            writes = self.assigned_in(body)
            self.changed = changed | writes
            self.unstable = outer or frozenset()
            if writes:
                self.unstable |= self.escaped(body)
            previous = self.jumps.graph
            self.jumps.graph = (
                self.jump_graph(body)
                if node.start_byte in self.jumps.graph_owners
                else None
            )
            run_statements(self.statement(body, inner, True))
            self.jumps.graph = previous
            self.unstable = outer
            self.changed = changed

    def escaped(self, body: tree_sitter.Node) -> frozenset[str]:
        """Names that escape by address or are written by a nested function."""
        names: set[str] = set()
        index = bisect.bisect_left(
            self.escapes, body.start_byte, key=lambda node: node.start_byte
        )
        # Nested functions account for their own local declarations. Skip
        # their children here so we don't count a shadowed name twice.
        end = body.start_byte
        while index < len(self.escapes):
            node = self.escapes[index]
            if node.start_byte >= body.end_byte:
                break
            index += 1
            if node.start_byte < end:
                continue
            end = node.end_byte
            if node.type == "func_literal":
                names.update(self.captured_writes(node))
            else:
                names.update(self.assigned_in(node))
        return frozenset(names)

    def captured_writes(self, function: tree_sitter.Node) -> set[str]:
        """Writes before a local declaration may still affect the outer variable."""
        own: set[str] = set()
        names: set[str] = set()
        for block in _fields(function, "body"):
            for statements in block.named_children:
                for item in statements.named_children:
                    names.update(self.assigned_in(item) - own)
                    if item.type == "short_var_declaration" and (
                        left := _field(item, "left")
                    ):
                        own.update(self.text(n) for n in left.named_children)
        return names

    def assigned_in(self, node: tree_sitter.Node) -> frozenset[str]:
        """The names assigned anywhere in `node`, nested functions included."""
        return names_between(self.assigned, node.start_byte, node.end_byte)

    def type_parameters(self, node: tree_sitter.Node, scope: Scope) -> Scope:
        """
        A scope inside `scope` that binds the type parameters of a generic
        function, method or type declaration `node`. Their members are
        unknown.
        """
        inner = Scope(scope)
        names: list[tree_sitter.Node] = []
        if parameter_list := _field(node, "type_parameters"):
            for declaration in parameter_list.named_children:
                names += _fields(declaration, "name")
        # A method names its receiver's type parameters: `func (b *box[T]) m()`.
        receiver = _field(node, "receiver")
        declarations = receiver.named_children if receiver else []
        type_node = _field(declarations[0], "type") if declarations else None
        while type_node is not None and type_node.type in (
            "pointer_type",
            "parenthesized_type",
        ):
            type_node = type_node.named_children[0]
        if type_node is not None and type_node.type == "generic_type":
            if arguments := _field(type_node, "type_arguments"):
                for element in arguments.named_children:
                    names += [
                        n for n in element.named_children if n.type == "type_identifier"
                    ]
        for name in names:
            inner.bind(self.text(name), LocalType(self.text(name)))
        return inner

    def reference_type_parameters(self, node: tree_sitter.Node, scope: Scope) -> None:
        """Records the catalog types in the constraints of `node`'s type parameters."""
        if parameter_list := _field(node, "type_parameters"):
            inner = self.type_parameters(node, scope)
            for declaration in parameter_list.named_children:
                if constraint := _field(declaration, "type"):
                    self.reference(constraint, inner)

    def parameters(
        self, node: tree_sitter.Node, scope: Scope
    ) -> list[tuple[str, Value]]:
        """Records the types in a parameter list and returns its names' values."""
        names: list[tuple[str, Value]] = []
        for declaration in node.named_children:
            type_node = _field(declaration, "type")
            parameter_type = self.type_of(type_node, scope) if type_node else None
            if type_node:
                self.reference(type_node, scope)
            for name in _fields(declaration, "name"):
                names.append((self.text(name), Value(parameter_type)))
        return names

    def type_of(self, node: tree_sitter.Node, scope: Scope) -> Type | None:
        """The type that a type expression such as `*cipher.Block` denotes."""
        node = _unwrap_type(node)
        if node.type == "qualified_type":
            package = _field(node, "package")
            name = _field(node, "name")
            binding = scope.lookup(self.text(package)) if package else None
            if isinstance(binding, Module) and name is not None:
                return Symbol(self.text(name), binding.paths)
        elif node.type == "type_identifier":
            binding = scope.lookup(self.text(node))
            if isinstance(binding, (LocalType, Symbol)):
                return binding
            name = self.text(node)
            if binding is None and self.dot_imports and name[0].isupper():
                return Symbol(name, self.dot_imports)
        return None

    def reference(self, node: tree_sitter.Node, scope: Scope) -> None:
        """
        Records a usage site for each catalog type that the type expression
        `node` names, e.g. both types in `map[string]*rsa.PublicKey` or
        `func(cipher.Block) cipher.Stream`, and walks the expressions in it,
        such as an array length `[sha256.Size]byte`.
        """
        if node.type == "qualified_type":
            if isinstance(target := self.type_of(node, scope), Symbol):
                self.record(target, node)
            return
        if node.type == "type_identifier":
            # A local type declared from a catalog type is bound to it, so
            # that members resolve, but its name does not name the symbol.
            if scope.lookup(self.text(node)) is None and (
                symbol := self.dot_imported(node)
            ):
                self.record(symbol, node)
            return
        length = _field(node, "length") if node.type == "array_type" else None
        if length is not None:
            self.evaluate(length, scope)
        for child in node.named_children:
            if child != length and child.type not in (
                "identifier",
                "field_identifier",
                "package_identifier",
                "raw_string_literal",
                "interpreted_string_literal",
            ):
                self.reference(child, scope)

    def evaluate(self, node: tree_sitter.Node, scope: Scope) -> Results:
        """
        Walks `node`, recording usage sites, and returns the types of its
        values (several for a call with several results).
        """
        kind = node.type
        if kind == "identifier":
            return self.identifier(node, scope)
        if kind == "binary_expression":
            return self.binary_expression(node, scope)
        if kind in ("call_expression", "selector_expression"):
            return self.chain(node, scope)
        if kind in ("parenthesized_expression", "unary_expression"):
            return self.unary_expression(node, scope)
        if kind == "composite_literal":
            return self.composite_literal(node, scope)
        if kind == "type_assertion_expression":
            return self.type_assertion(node, scope)
        if kind == "type_conversion_expression":
            return self.generic_call(node, scope)
        return self.evaluate_child(node, scope)

    def evaluate_child(self, node: tree_sitter.Node, scope: Scope) -> Results:
        kind = node.type
        if kind == "assignment_statement":
            self.assignment(node, scope)
            return ()
        if kind == "for_clause":
            self.for_clause(node, scope)
            return ()
        if kind == "func_literal":
            self.function(node, scope)
            return ()
        if self.bind_statement(node, scope):
            return ()
        if kind in TYPES:
            # `new(tls.Config)`, `make([]tls.Certificate, n)`.
            self.reference(node, scope)
            return ()
        if kind in ("inc_statement", "dec_statement"):
            scope.invalidate(self.assigned_in(node))
        for child in node.named_children:
            self.evaluate(child, scope)
        return ()

    def identifier(self, node: tree_sitter.Node, scope: Scope) -> Results:
        binding = scope.lookup(self.text(node))
        if binding is None:
            # A dot-imported function or variable used as a value.
            if symbol := self.dot_imported(node):
                self.record(symbol, node)
                return (self.catalog.field_type(symbol),)
        return (binding.type,) if isinstance(binding, Value) else ()

    def binary_expression(self, node: tree_sitter.Node, scope: Scope) -> Results:
        # Generated code chains thousands of operands (`"" + "..." + ...`),
        # deeper than recursion allows, so walk the left operands in a
        # loop. As before, a binary expression's value has no known type.
        operands: list[tree_sitter.Node] = []
        left: tree_sitter.Node | None = node
        while left is not None and left.type == "binary_expression":
            if right := _field(left, "right"):
                operands.append(right)
            left = _field(left, "left")
        if left is not None:
            self.evaluate(left, scope)
        for operand in reversed(operands):
            self.evaluate(operand, scope)
        return ()

    def unary_expression(self, node: tree_sitter.Node, scope: Scope) -> Results:
        kind = node.type
        # Walk nested parentheses and operators in a loop, as generated
        # code can nest them deeper than recursion allows. `(x)`, `&x`
        # and `*x` keep the type of `x`.
        keeps_type = True
        while kind in ("parenthesized_expression", "unary_expression"):
            operator = node.children[0].type
            if kind == "unary_expression" and operator not in ("&", "*"):
                keeps_type = False
            node = _field(node, "operand") or node.named_children[0]
            kind = node.type
        types = self.evaluate(node, scope)
        return types if keeps_type else ()

    def type_assertion(self, node: tree_sitter.Node, scope: Scope) -> Results:
        if operand := _field(node, "operand"):
            self.evaluate(operand, scope)
        type_node = _field(node, "type")
        if type_node is None:
            return ()
        self.reference(type_node, scope)
        return (self.type_of(type_node, scope),)

    def statement(self, node: tree_sitter.Node, scope: Scope, live: bool) -> Steps:
        """Visit every statement once and return whether execution can continue."""
        kind = node.type
        if kind == "goto_statement":
            label = next(
                (c for c in node.named_children if c.type == "label_name"), None
            )
            if live and label:
                self.jumps.jump(self.label_key(label), scope, position=node.start_byte)
            return False
        if kind in ("statement_list", "block", "labeled_statement"):
            if kind == "block":
                scope = scope.block()
            elif label := _field(node, "label"):
                live = self.jumps.arrive(self.label_key(label), scope, fallthrough=live)
            return (yield from self.sequence(node, scope, live))
        if kind == "if_statement":
            return (yield from self.conditional(node, scope, live))
        if kind in CONTROLS:
            return (yield from self.control_statement(node, scope, live))
        self.evaluate(node, scope)
        return live and kind not in (
            "return_statement",
            "continue_statement",
            "break_statement",
            "fallthrough_statement",
        )

    def sequence(self, node: tree_sitter.Node, scope: Scope, live: bool) -> Steps:
        path = scope
        for child in node.named_children:
            if child.type in ("label_name", "comment"):
                continue
            if not live and path is scope:
                path = scope.fork()
            live = yield self.statement(child, path, live)
            if live and path is not scope:
                scope.join([path])
                path = scope
        return live

    def control_statement(
        self, node: tree_sitter.Node, scope: Scope, live: bool
    ) -> Steps:
        # The initializer runs once. Assignments reach outer declarations,
        # while short declarations stay in this block.
        inner = scope.block()
        init = _field(node, "initializer")
        if init:
            self.evaluate(init, inner)
        start = init.end_byte if init else node.start_byte
        inner.invalidate(names_between(self.assigned, start, node.end_byte))
        inner = inner.fork()
        if node.type == "type_switch_statement":
            return (yield from self.type_switch(node, inner, live))
        for child in node.named_children:
            if child == init:
                continue
            if child.type in CASES:
                yield from self.sequence(child, inner.fork().block(), live)
            else:
                yield self.statement(child, inner, live)
        return live

    def jump_graph(self, body: tree_sitter.Node) -> JumpGraph:
        """Index statements in source order without evaluating their operands."""
        graph = JumpGraph()
        graph.edge(-1, body.start_byte)
        controls: dict[str, Statement] = {}
        pending = [Statement(body)]
        while pending:
            step = pending.pop()
            node = step.node
            graph.advance(node.start_byte)
            if node.type in SCOPES:
                graph.block(node.end_byte)
            if node.type in CONTROLS or node.type in (
                "if_statement",
                "labeled_statement",
                "goto_statement",
                "return_statement",
            ):
                graph.prefix = False
            pending.extend(self.successors(graph, step, controls))
        graph.prepare()
        return graph

    def successors(
        self, graph: JumpGraph, step: Statement, controls: dict[str, Statement]
    ) -> list[Statement]:
        node = step.node
        pos = node.start_byte
        kind = node.type
        if kind == "if_statement":
            if init := _field(node, "initializer"):
                self.index_write(graph, init, pos)
            return step.alternatives(
                graph, [_field(node, "consequence"), _field(node, "alternative")]
            )
        if kind in CONTROLS:
            if node.parent and node.parent.type == "labeled_statement":
                if label := _field(node.parent, "label"):
                    controls[self.text(label)] = step
            return self.control_edges(graph, step)
        if kind in CASES or kind in ("block", "labeled_statement"):
            return step.sequence(graph, self.statements_in(node))
        if kind in (
            "goto_statement",
            "break_statement",
            "continue_statement",
            "return_statement",
        ):
            self.exit_edge(graph, step, controls)
        else:
            self.index_write(graph, node, pos)
            graph.edge(pos, step.after)
        return []

    def statements_in(self, node: tree_sitter.Node) -> list[tree_sitter.Node]:
        # A statement list shares its start offset with its first child.
        children = []
        for child in node.named_children:
            if child.type == "statement_list":
                children.extend(child.named_children)
            elif child.type == "receive_statement" or (
                node.type == "labeled_statement" and child.type != "label_name"
            ):
                children.append(child)
        return children

    def exit_edge(
        self, graph: JumpGraph, step: Statement, controls: dict[str, Statement]
    ) -> None:
        node = step.node
        label = next((c for c in node.named_children if c.type == "label_name"), None)
        target = controls.get(self.text(label)) if label else None
        if node.type == "goto_statement":
            if (
                label
                and (dst := self.jumps.labels.get(self.label_key(label))) is not None
            ):
                graph.jump(node.start_byte, dst)
        elif node.type == "break_statement":
            graph.edge(node.start_byte, target.after if target else step.stop)
        elif node.type == "continue_statement":
            graph.edge(
                node.start_byte, target.node.start_byte if target else step.again
            )

    def control_edges(self, graph: JumpGraph, step: Statement) -> list[Statement]:
        node = step.node
        graph.edge(node.start_byte, step.after)
        pending = []
        init = _field(node, "initializer")
        if init:
            self.index_write(graph, init, node.start_byte)
        for child in reversed(node.named_children):
            if child == init:
                continue
            if child.type in CASES or child.type == "block":
                pending.append(
                    step.body(graph, child, loop=node.type == "for_statement")
                )
            else:
                for name in self.assigned_in(child):
                    graph.write(node.start_byte, name, None)
        return pending

    def index_write(self, graph: JumpGraph, node: tree_sitter.Node, pos: int) -> None:
        if node.type in ("var_declaration", "const_declaration"):
            for spec in self.specs(node):
                for name in _fields(spec, "name"):
                    graph.declare(pos, self.text(name), name.start_byte)
        elif node.type in ("short_var_declaration", "receive_statement"):
            self.index_short(graph, node, pos)
        elif node.type in ("assignment_statement", "inc_statement", "dec_statement"):
            start = bisect.bisect_left(self.assigned, (node.start_byte, ""))
            end = bisect.bisect_left(self.assigned, (node.end_byte, ""))
            for offset, text in self.assigned[start:end]:
                graph.write(
                    pos, text, offset if node.type == "assignment_statement" else None
                )

    def index_short(self, graph: JumpGraph, node: tree_sitter.Node, pos: int) -> None:
        if node.type == "receive_statement" and not any(
            c.type == ":=" for c in node.children
        ):
            for name in self.assigned_in(node):
                graph.write(pos, name, None)
            return
        if left := _field(node, "left"):
            for name in left.named_children:
                if name.type == "identifier" and self.text(name) != "_":
                    graph.declare(pos, self.text(name), name.start_byte, reuse=True)

    def bind_statement(self, node: tree_sitter.Node, scope: Scope) -> bool:
        """Handle declarations and the names introduced by range or receive."""
        kind = node.type
        if kind == "short_var_declaration":
            self.assign(_field(node, "left"), _field(node, "right"), None, scope)
        elif kind in ("var_declaration", "const_declaration"):
            self.declarations(node, scope)
        elif kind == "type_declaration":
            self.declare_types([node], scope)
        elif kind == "range_clause":
            if right := _field(node, "right"):
                self.evaluate(right, scope)
            # Element types are not tracked; binding the names still shadows.
            self.assign(_field(node, "left"), None, None, scope)
        elif kind == "receive_statement":
            self.receive(node, scope)
        else:
            return False
        return True

    def receive(self, node: tree_sitter.Node, scope: Scope) -> None:
        # `case v := <-ch:` in a select. Channel element types are not
        # tracked; binding the names still shadows.
        if right := _field(node, "right"):
            self.evaluate(right, scope)
        left = _field(node, "left")
        if any(child.type == ":=" for child in node.children):
            self.assign(left, None, None, scope)
        elif left:
            self.evaluate(left, scope)
            scope.invalidate(self.assigned_in(node))

    def for_clause(self, node: tree_sitter.Node, scope: Scope) -> None:
        if init := _field(node, "initializer"):
            self.evaluate(init, scope)
        if node.parent:
            scope.invalidate(self.assigned_in(node.parent))
        if condition := _field(node, "condition"):
            self.evaluate(condition, scope)
        if update := _field(node, "update"):
            self.evaluate(update, scope.fork())

    def assignment(self, node: tree_sitter.Node, scope: Scope) -> None:
        left = _field(node, "left")
        right = _field(node, "right")
        targets = left.named_children if left else []
        for target in targets:
            destination = unparenthesized(target)
            self.evaluate(destination, scope)
            if destination.type == "selector_expression":
                self.written(destination)
        if any(c.type == "=" for c in node.children):
            self.assign_names(targets, right, None, scope, replace=True)
        else:
            if right:
                self.evaluate(right, scope)
            scope.invalidate(self.assigned_in(node))

    def conditional(self, node: tree_sitter.Node, scope: Scope, live: bool) -> Steps:
        if init := _field(node, "initializer"):
            scope = scope.block()
            self.evaluate(init, scope)
        if test := _field(node, "condition"):
            self.evaluate(test, scope)
        ends = []
        for field in ("consequence", "alternative"):
            branch = _field(node, field)
            path = scope.fork() if field == "consequence" else scope
            completes = (yield self.statement(branch, path, live)) if branch else live
            if completes:
                ends.append(path)
        if ends and ends != [scope]:
            scope.join(ends)
        return bool(ends)

    def specs(self, node: tree_sitter.Node) -> list[tree_sitter.Node]:
        specs = node.named_children
        if specs and specs[0].type in ("var_spec_list", "const_spec_list"):
            specs = specs[0].named_children
        return specs

    def declarations(self, node: tree_sitter.Node, scope: Scope) -> None:
        """
        `var` and `const` declarations. In a group, a constant without a type
        or value repeats the previous type.
        """
        specs = self.specs(node)
        previous: tree_sitter.Node | None = None
        for spec in specs:
            type_node = _field(spec, "type")
            value = _field(spec, "value")
            if type_node is not None:
                self.reference(type_node, scope)
            if node.type == "const_declaration" and type_node is None and value is None:
                type_node = previous
            previous = type_node
            declared = self.type_of(type_node, scope) if type_node else None
            names = [n for n in spec.named_children if n.type == "identifier"]
            constant = node.type == "const_declaration"
            self.assign_names(names, value, declared, scope, constant=constant)

    def assign(
        self,
        left: tree_sitter.Node | None,
        right: tree_sitter.Node | None,
        declared: Type | None,
        scope: Scope,
    ) -> None:
        self.assign_names(left.named_children if left else [], right, declared, scope)

    def assign_names(
        self,
        names: list[tree_sitter.Node],
        right: tree_sitter.Node | None,
        declared: Type | None,
        scope: Scope,
        *,
        constant: bool = False,
        replace: bool = False,
    ) -> None:
        """
        Evaluates the values in `right`, then binds `names` to their types
        and their current known values. Of several results of one call,
        only one whose type the catalog gives is that call's value.
        """
        names = [name for name in names if name.type != "comment"]
        values = (
            [c for c in right.named_children if c.type != "comment"] if right else []
        )
        knowns: list[Argument | None]
        if len(values) == 1 and len(names) > 1:
            types = list(self.evaluate(values[0], scope))
            value = self.known(values[0], scope)
            knowns = [value if t is not None else None for t in types]
        else:
            types = [next(iter(self.evaluate(value, scope)), None) for value in values]
            knowns = [self.known(value, scope) for value in values]
        for index, name in enumerate(names):
            while name.type == "parenthesized_expression" and name.named_children:
                name = name.named_children[0]
            if name.type != "identifier" or self.text(name) == "_":
                continue
            value_type = declared or (types[index] if index < len(types) else None)
            known = knowns[index] if index < len(knowns) else None
            if not constant and (
                self.unstable is None or self.text(name) in self.unstable
            ):
                known = None
            if replace:
                scope.assign(self.text(name), known)
            else:
                scope.bind(self.text(name), Value(value_type, known))

            if self.jumps.graph:
                self.jumps.graph.save(scope, self.text(name), name.start_byte)

    def type_switch(self, node: tree_sitter.Node, scope: Scope, live: bool) -> Steps:
        """`switch v := x.(type)`: in a case with one type, `v` has that type."""
        if value := _field(node, "value"):
            self.evaluate(value, scope)
        alias = _field(node, "alias")
        names = alias.named_children if alias else []
        for case in node.named_children:
            if case.type not in ("type_case", "default_case"):
                continue
            inner = scope.fork().block()
            case_type = self.case_type(case, scope)
            for name in names:
                inner.bind(self.text(name), Value(case_type))
            for child in case.named_children:
                if child.type == "statement_list":
                    yield self.statement(child, inner, live)
        return live

    def case_type(self, case: tree_sitter.Node, scope: Scope) -> Type | None:
        types = _fields(case, "type")
        for type_node in types:
            self.reference(type_node, scope)
        return self.type_of(types[0], scope) if len(types) == 1 else None

    def generic_call(self, node: tree_sitter.Node, scope: Scope) -> Results:
        """
        Calls with explicit type arguments, e.g. `kdf.Derive[Key](x)`.
        Without type information these parse as conversions to a generic type.
        """
        type_node = _field(node, "type")
        callee = None
        site: int | None = None
        if type_node is not None and type_node.type == "generic_type":
            callee = self.type_of(type_node, scope)
            name = _field(type_node, "type")
            if (
                isinstance(callee, Symbol)
                and name is not None
                and not (
                    name.type == "type_identifier"
                    and scope.lookup(self.text(name)) is not None
                )
            ):
                # Not a local type declared from a catalog type.
                site = self.record(callee, type_node)
            if arguments := _field(type_node, "type_arguments"):
                self.reference(arguments, scope)
        elif type_node is not None:
            # A conversion to a type that is not an expression: `[]byte(x)`.
            self.reference(type_node, scope)
        if operand := _field(node, "operand"):
            self.evaluate(operand, scope)
        is_call = isinstance(callee, Symbol) and not self.catalog.is_type(callee)
        if site is not None and operand is not None:
            self.called(node, site, [operand], is_call, scope)
        if is_call and isinstance(callee, Symbol):
            return self.catalog.returns(callee)
        return (callee,) if callee else ()

    def chain(self, node: tree_sitter.Node, scope: Scope) -> Results:
        """
        Walks a call `f(...)` or selector `x.name` and returns the types of
        its values. Generated code nests calls as arguments, `f(f(f(...)))`,
        deeper than recursion allows, so each chain is a generator that
        yields the calls in its arguments, and the chains run from a stack.
        """
        stack = [self.links(node, scope)]
        sent: Results | None = None
        while True:
            try:
                inner = stack[-1].send(sent) if sent is not None else next(stack[-1])
            except StopIteration as done:
                stack.pop()
                if not stack:
                    return done.value
                sent = done.value
                continue
            stack.append(self.links(inner, scope))
            sent = None

    def links(
        self, node: tree_sitter.Node, scope: Scope
    ) -> Generator[tree_sitter.Node, Results, Results]:
        """
        Walks a call `f(...)` or selector `x.name` and the calls and
        selectors it is applied to, as in `b.X().Y.Z()`, and returns the
        types of its values. Generated builders chain calls deeper than
        recursion allows, so the chain is walked in a loop, innermost first.
        Yields each call or selector in an argument, also in parentheses or
        behind an operator, to be walked by `chain`.
        """
        links: list[tree_sitter.Node] = []
        inner: tree_sitter.Node | None = node
        while inner is not None and inner.type in (
            "call_expression",
            "selector_expression",
        ):
            links.append(inner)
            inner = _chained(inner)
        # What the previous (inner) link refers to, and the types of its values.
        referent: Symbol | LocalFunction | None = None
        types: Results = ()
        for index in reversed(range(len(links))):
            link = links[index]
            operand = _chained(link)
            # Whether `operand` is the previous link, already walked.
            walked = index + 1 < len(links)
            if link.type == "selector_expression":
                referent, types = self.selector(link, operand, types, walked, scope)
                continue
            callee: Symbol | LocalFunction | None = None
            if operand is None:
                pass
            elif walked:
                # A call of a call's result has no known callee.
                if operand.type == "selector_expression":
                    callee = referent
            elif operand.type == "identifier":
                binding = scope.lookup(self.text(operand))
                if isinstance(binding, (Symbol, LocalFunction)):
                    callee = binding
                elif binding is None and (symbol := self.dot_imported(operand)):
                    self.record(symbol, operand)
                    callee = symbol
            else:
                self.evaluate(operand, scope)
            # `f[hash.Hash](x)`.
            if type_arguments := _field(link, "type_arguments"):
                self.reference(type_arguments, scope)
            if arguments := _field(link, "arguments"):
                for argument in arguments.named_children:
                    inner = argument
                    while inner.type in (
                        "parenthesized_expression",
                        "unary_expression",
                    ):
                        inner = _field(inner, "operand") or inner.named_children[0]
                    if inner.type in ("call_expression", "selector_expression"):
                        yield inner
                    else:
                        self.evaluate(argument, scope)
            values = [
                child
                for child in (arguments.named_children if arguments else [])
                if child.type != "comment"
            ]
            self.record_call(link, operand, callee, values, scope)
            referent = None
            if isinstance(callee, LocalFunction):
                if not values and callee.literal:
                    self.literals[_key(link)] = callee.literal
                types = callee.returns
            elif isinstance(callee, Symbol) and self.catalog.is_type(callee):
                types = (callee,)
            elif isinstance(callee, Symbol):
                types = self.catalog.returns(callee, self.hints(values, scope))
            else:
                types = ()
        return types

    def record_call(
        self,
        link: tree_sitter.Node,
        operand: tree_sitter.Node | None,
        callee: Symbol | LocalFunction | None,
        values: list[tree_sitter.Node],
        scope: Scope,
    ) -> None:
        if operand is None:
            return
        if isinstance(callee, Symbol):
            site = self.produced.get(_key(operand))
            if site is not None:
                self.called(
                    link, site.site, values, not self.catalog.is_type(callee), scope
                )
        elif (
            operand.type == "identifier"
            and self.text(operand) == "new"
            and scope.lookup("new") is None
            and len(values) == 1
        ):
            self.construct(values[0])

    def selector(
        self,
        node: tree_sitter.Node,
        operand: tree_sitter.Node | None,
        operand_types: Results,
        walked: bool,
        scope: Scope,
    ) -> tuple[Symbol | LocalFunction | None, Results]:
        """
        For `x.name`, returns what `name` refers to (a catalog symbol or a
        local method) and the type of its value, if known. If `walked`, `x`
        has been walked already and has the types `operand_types`.
        """
        field = _field(node, "field")
        if operand is None or field is None:
            return None, (None,)
        name = self.text(field)
        if not walked and operand.type == "identifier":
            binding = scope.lookup(self.text(operand))
            if isinstance(binding, Module):
                symbol = Symbol(name, binding.paths)
                self.record(symbol, node)
                return symbol, (self.catalog.field_type(symbol),)
        if not walked:
            operand_types = self.evaluate(operand, scope)
        receiver = self.known(operand, scope)
        found, value_type = self.member(
            next(iter(operand_types), None),
            name,
            node,
            receiver if isinstance(receiver, SiteValue) else None,
        )
        return found, (value_type,)

    def member(
        self,
        owner: Type | None,
        name: str,
        node: tree_sitter.Node,
        receiver: SiteValue | None = None,
    ) -> tuple[Symbol | LocalFunction | None, Type | None]:
        """
        The member `name` of a value of type `owner`, and its type. Records a
        site at `node` if a catalog lists the member, with the value of the
        `receiver` it is a member of, if known.
        """
        # Search `owner` and the types it embeds breadth-first, as Go does.
        found: Symbol | None = None
        queue: list[Type] = [owner] if owner is not None else []
        seen: set[LocalType] = set()
        while queue and found is None:
            current = queue.pop(0)
            if isinstance(current, Symbol):
                found = find_member(self.catalog, current, name, SEPARATOR)
            elif current not in seen:
                seen.add(current)
                if name in current.methods:
                    return current.methods[name], None
                if name in current.fields:
                    return None, current.fields[name]
                queue.extend(current.embedded)
        if found is None:
            return None, None
        field_type = self.catalog.field_type(found)
        if self.catalog.declares(found):
            syntax = Syntax.READ if self.catalog.is_field(found) else Syntax.REFERENCE
            self.record(found, node, receiver, syntax=syntax)
        return found, field_type

    def composite_literal(self, node: tree_sitter.Node, scope: Scope) -> Results:
        """
        `T{...}` and `&T{...}`: records the keyed fields of `T` it sets.
        Generated tables nest literals deeper than recursion allows, so the
        elements of nested literals are walked from a stack, in source order.
        """
        pending: list[Callable[[], None]] = []
        literal_type = self.literal(node, scope, pending)
        while pending:
            pending.pop()()
        type_node = _field(node, "type")
        if type_node is not None and (site := self.produced.get(_key(type_node))):
            self.produced[_key(node)] = site
        return (literal_type,)

    def literal(
        self,
        node: tree_sitter.Node,
        scope: Scope,
        pending: list[Callable[[], None]],
    ) -> Type | None:
        """
        Records the type of the composite literal `node` and adds the walks
        of its elements to `pending`. Returns the literal's type.
        """
        type_node = _field(node, "type")
        if type_node is not None:
            self.reference(type_node, scope)
            self.construct(type_node)
        literal_type = self.type_of(type_node, scope) if type_node else None
        element = _element_type(type_node) if type_node else None
        if body := _field(node, "body"):
            self.literal_value(body, literal_type, element, scope, pending)
        return literal_type

    def literal_value(
        self,
        node: tree_sitter.Node,
        owner: Type | None,
        element: tree_sitter.Node | None,
        scope: Scope,
        pending: list[Callable[[], None]],
    ) -> None:
        """
        Adds the walks of the elements of `node`, the body of a composite
        literal of type `owner`, to `pending`, the first element on top.
        """
        for child in reversed(node.named_children):
            pending.append(
                functools.partial(
                    self.literal_element, child, owner, element, scope, pending
                )
            )

    def literal_element(
        self,
        node: tree_sitter.Node,
        owner: Type | None,
        element: tree_sitter.Node | None,
        scope: Scope,
        pending: list[Callable[[], None]],
    ) -> None:
        """
        An element of a composite literal of type `owner`. Keys of a struct
        literal are its fields; elements whose type is elided (`{...}` in a
        slice literal) have the type that the type expression `element`
        denotes.
        """
        value: tree_sitter.Node | None = node
        value_type = self.type_of(element, scope) if element else None
        value_element = _element_type(element) if element else None
        if node.type == "keyed_element":
            key = _field(node, "key")
            value = _field(node, "value")
            name = key.named_children[0] if key and key.named_children else None
            if element is None and name is not None and name.type == "identifier":
                value_type = self.member(owner, self.text(name), name)[1]
                self.written(name)
            elif key is not None and not (name and name.type == "identifier"):
                # A bare identifier is a field name, not a value.
                self.evaluate(key, scope)
        if value is None:
            return
        inner = self.literal_body(value)
        if inner is not None and inner.type == "literal_value":
            self.literal_value(inner, value_type, value_element, scope, pending)
        elif inner is not None and inner.type == "composite_literal":
            # `T{...}` or `&T{...}`; its type is not needed.
            self.literal(inner, scope, pending)
        else:
            self.evaluate(value, scope)

    @staticmethod
    def literal_body(value: tree_sitter.Node) -> tree_sitter.Node | None:
        """Unwrap the address operator in a nested composite literal."""
        inner = value.named_children[0] if value.named_children else None
        if inner is not None and inner.type == "unary_expression":
            operand = _field(inner, "operand")
            if inner.children[0].type == "&" and operand is not None:
                inner = operand
        return inner

    def dot_imported(self, node: tree_sitter.Node) -> Symbol | None:
        """
        The symbol an unbound identifier names through dot imports, which
        only bring exported (capitalised) names into scope.
        """
        name = self.text(node)
        if self.dot_imports and name[0].isupper():
            return Symbol(name, self.dot_imports)
        return None

    def record(
        self,
        symbol: Symbol,
        node: tree_sitter.Node,
        receiver: SiteValue | None = None,
        *,
        syntax: Syntax = Syntax.REFERENCE,
    ) -> int:
        """Records a site at `node`, which then has its value; returns its index."""
        self.sites.append(
            UsageSite(
                syntax=syntax,
                target=symbol,
                text=self.text(node),
                location=Location.from_node(self.file, self.data, node),
                receiver=receiver,
            )
        )
        index = len(self.sites) - 1
        self.produced[_key(node)] = SiteValue(index)
        return index

    def construct(self, node: tree_sitter.Node) -> None:
        site = self.produced.get(_key(node))
        if site is not None:
            self.sites[site.site] = dataclasses.replace(
                self.sites[site.site], syntax=Syntax.CALL, construction=True
            )

    def written(self, node: tree_sitter.Node) -> None:
        site = self.produced.get(_key(node))
        if site is not None:
            self.sites[site.site] = dataclasses.replace(
                self.sites[site.site], syntax=Syntax.WRITE
            )

    def called(
        self,
        call: tree_sitter.Node,
        site: int,
        arguments: list[tree_sitter.Node],
        is_call: bool,
        scope: Scope,
    ) -> None:
        """
        `call` calls or converts to the symbol of site number `site` with
        `arguments`, already walked: records their known values on the
        site. A call's value is the site's; a conversion to a catalog type,
        `cipher.AEAD(x)`, has the value of `x`, or its own if `x` is a
        literal, `crypto.Hash(2)`.
        """
        values = [self.known(argument, scope) for argument in arguments]
        while values and values[-1] is None:
            values.pop()
        self.sites[site] = dataclasses.replace(
            self.sites[site], arguments=tuple(values), syntax=Syntax.CALL
        )
        value = SiteValue(site) if is_call else None
        if not is_call and len(arguments) == 1:
            known = self.known(arguments[0], scope)
            value = known if isinstance(known, SiteValue) else None
            if isinstance(known, Literal):
                value = SiteValue(site)
        if value is not None:
            self.produced[_key(call)] = value

    def hints(
        self, arguments: list[tree_sitter.Node], scope: Scope
    ) -> list[str | int | Symbol | None]:
        """
        The values of a call's arguments that result types can depend on:
        literals, and the symbols of sites (constants).
        """
        hints: list[str | int | Symbol | None] = []
        for argument in arguments:
            known = self.known(argument, scope)
            if isinstance(known, Literal):
                hints.append(known.value)
            elif isinstance(known, SiteValue):
                hints.append(self.sites[known.site].target)
            else:
                hints.append(None)
        return hints

    def known(self, node: tree_sitter.Node, scope: Scope) -> Argument | None:
        """
        The value of the expression `node`, already walked, if it is known:
        a literal, a site's value, or a name bound to a known value, also in
        parentheses, behind `&` or `*`, converted or asserted to a type.
        """
        while True:
            if (site := self.produced.get(_key(node))) is not None:
                return site
            if node.type == "call_expression":
                return self.literals.get(_key(node))
            kind = node.type
            if kind == "parenthesized_expression" and node.named_children:
                node = node.named_children[0]
            elif kind == "unary_expression" and node.children[0].type in ("&", "*"):
                if (operand := _field(node, "operand")) is None:
                    return None
                node = operand
            elif kind in ("type_assertion_expression", "type_conversion_expression"):
                if (operand := _field(node, "operand")) is None:
                    return None
                node = operand
            else:
                break
        if kind == "binary_expression" and node.end_byte - node.start_byte < 512:
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            operator = node.child_by_field_name("operator")
            if left and right and operator:
                a = self.known(left, scope)
                b = self.known(right, scope)
                return arithmetic(a, operator.type, b, 2147483647)
        if kind == "int_literal":
            value = _go_int(self.text(node))
            return None if value is None else Literal(value)
        if kind in ("interpreted_string_literal", "raw_string_literal"):
            text = _go_string(node, self.data)
            if text is None or len(text) > MAX_LITERAL:
                return None
            return Literal(text)
        if kind == "identifier":
            binding = scope.lookup(self.text(node))
            if isinstance(binding, Value):
                return binding.known
        return None


class _Definitions:
    """Collects the exported declarations of one library file."""

    def __init__(
        self, data: bytes, module: str, package: str, packages: dict[str, set[str]]
    ) -> None:
        self.data = data
        self.module = module
        self.package = package
        # Library source imports each package under one path.
        self.imports = {name: min(paths) for name, paths in packages.items()}
        self.found: list[Definition] = []

    def text(self, node: tree_sitter.Node) -> str:
        return node_text(self.data, node)

    def add(
        self,
        name: str,
        is_type: bool = False,
        bases: tuple[TypeRef, ...] = (),
        returns: tuple[TypeRef | None, ...] = (),
        value_type: TypeRef | None = None,
        is_field: bool = False,
        is_interface: bool = False,
        defined_from: TypeRef | None = None,
    ) -> None:
        """Adds `name` if it is exported, i.e. each of its parts is capitalised."""
        if all(part[:1].isupper() for part in name.split(SEPARATOR)):
            self.found.append(
                Definition(
                    self.module,
                    name,
                    is_type,
                    bases,
                    returns,
                    value_type,
                    is_field,
                    is_interface,
                    defined_from,
                )
            )

    def ref(self, node: tree_sitter.Node | None) -> TypeRef | None:
        """The type a type expression refers to: in an imported package, or this one."""
        if node is None:
            return None
        node = _unwrap_type(node)
        if node.type == "qualified_type":
            package = _field(node, "package")
            name = _field(node, "name")
            if package and name and self.text(package) in self.imports:
                return TypeRef(self.imports[self.text(package)], self.text(name))
        elif node.type == "type_identifier":
            return TypeRef(self.module, self.text(node))
        return None

    def results(self, node: tree_sitter.Node | None) -> tuple[TypeRef | None, ...]:
        if node is None:
            return ()
        if node.type != "parameter_list":
            return (self.ref(node),)
        results: list[TypeRef | None] = []
        for declaration in node.named_children:
            result = self.ref(_field(declaration, "type"))
            results += [result] * max(1, len(_fields(declaration, "name")))
        return tuple(results)

    def source_file(self, root: tree_sitter.Node) -> list[Definition]:
        for node in root.named_children:
            name = _field(node, "name")
            if node.type == "function_declaration" and name:
                self.add(self.text(name), returns=self.results(_field(node, "result")))
            elif node.type == "method_declaration" and name:
                self.method(node, self.text(name))
            elif node.type == "type_declaration":
                for spec in node.named_children:
                    self.type_spec(spec)
            elif node.type in ("var_declaration", "const_declaration"):
                self.values(node)
        return self.found

    def method(self, node: tree_sitter.Node, name: str) -> None:
        receiver = _field(node, "receiver")
        declarations = receiver.named_children if receiver else []
        type_node = _field(declarations[0], "type") if declarations else None
        if type_node is not None:
            owner = self.text(_unwrap_type(type_node))
            returns = self.results(_field(node, "result"))
            self.add(f"{owner}{SEPARATOR}{name}", returns=returns)

    def type_spec(self, spec: tree_sitter.Node) -> None:
        name_node = _field(spec, "name")
        body = _field(spec, "type")
        if name_node is None or body is None:
            return
        name = self.text(name_node)
        bases: list[TypeRef] = []
        if body.type == "interface_type":
            for element in body.named_children:
                if element.type == "type_elem" and (
                    base := self.ref(element.named_children[0])
                ):
                    bases.append(base)
                elif element.type == "method_elem" and (
                    method := _field(element, "name")
                ):
                    returns = self.results(_field(element, "result"))
                    self.add(f"{name}{SEPARATOR}{self.text(method)}", returns=returns)
        elif body.type == "struct_type":
            for declaration in body.named_children[0].named_children:
                type_node = _field(declaration, "type")
                if declaration.type != "field_declaration" or type_node is None:
                    continue
                names = [self.text(n) for n in _fields(declaration, "name")]
                if not names:
                    # An embedded field: its members are promoted, and it is
                    # named after its type.
                    if base := self.ref(type_node):
                        bases.append(base)
                    names = [self.text(_unwrap_type(type_node)).rsplit(".", 1)[-1]]
                for field_name in names:
                    self.add(
                        f"{name}{SEPARATOR}{field_name}",
                        value_type=self.ref(type_node),
                        is_field=True,
                    )
        elif spec.type == "type_alias":
            if base := self.ref(body):
                bases.append(base)
        else:
            # `type X Y`: which of Y's members X has depends on what Y is,
            # which only the whole library tells. A defined pointer type
            # has no methods.
            if body.type != "pointer_type":
                self.add(name, is_type=True, defined_from=self.ref(body))
            else:
                self.add(name, is_type=True)
            return
        self.add(
            name,
            is_type=True,
            bases=tuple(bases),
            is_interface=body.type == "interface_type",
        )

    def values(self, node: tree_sitter.Node) -> None:
        specs = node.named_children
        if specs and specs[0].type in ("var_spec_list", "const_spec_list"):
            specs = specs[0].named_children
        previous: tree_sitter.Node | None = None
        for spec in specs:
            type_node = _field(spec, "type")
            if node.type == "const_declaration" and type_node is None:
                if _field(spec, "value") is None:
                    type_node = previous
            previous = type_node
            names = [n for n in spec.named_children if n.type == "identifier"]
            value = _field(spec, "value")
            values = value.named_children if value else []
            for index, name in enumerate(names):
                value_type = self.ref(type_node)
                if type_node is None and len(values) == len(names):
                    value_type = self.literal_type(values[index])
                self.add(self.text(name), value_type=value_type)

    def literal_type(self, node: tree_sitter.Node) -> TypeRef | None:
        """The type of a value written `T{...}` or `&T{...}`, e.g. `var X = T{}`."""
        if node.type == "unary_expression" and node.children[0].type == "&":
            node = node.named_children[0]
        if node.type == "composite_literal":
            return self.ref(_field(node, "type"))
        return None
