from __future__ import annotations

import re
from collections import defaultdict
from pathlib import Path

import tree_sitter

from ...catalog import Catalog
from ...model import (
    Definition,
    FileScan,
    Location,
    SourceFile,
    Symbol,
    TypeRef,
    UsageSite,
)
from ...plugin import LanguagePlugin
from ...scopes import (
    LocalFunction,
    LocalType,
    Module,
    Scope,
    Type,
    Value,
    find_member,
)
from ...treesitter import Captures, matches, node_text

# Methods and fields are named `Type.Member`.
SEPARATOR = "."

# Nodes that open a new lexical scope.
SCOPES = {
    "block",
    "if_statement",
    "for_statement",
    "expression_switch_statement",
    "select_statement",
    "expression_case",
    "default_case",
    "communication_case",
}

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
        packages, dot_imports = self._imports(
            data, matches(self.queries["go"], tree.root_node)
        )
        scope = Scope()
        for name, paths in packages.items():
            scope.bind(name, Module(frozenset(paths)))
        walker = _Walker(file, data, catalog, frozenset(dot_imports))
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
            if not path.name.endswith("_test.go") and path.is_file()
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
    ) -> None:
        self.file = file
        self.data = data
        self.catalog = catalog
        self.dot_imports = dot_imports
        self.sites: list[UsageSite] = []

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
            scope.bind(self.text(name), function)
            return
        receiver = _field(node, "receiver")
        declarations = receiver.named_children if receiver else []
        if declarations and (type_node := _field(declarations[0], "type")):
            owner = self.type_of(type_node, scope)
            if isinstance(owner, LocalType):
                owner.methods[self.text(name)] = function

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
        self.reference_type_parameters(node, scope)
        for parameters in ("receiver", "parameters", "result"):
            parameter_list = _field(node, parameters)
            if parameter_list and parameter_list.type == "parameter_list":
                self.parameters(parameter_list, inner)
            elif parameter_list:
                # A single result type: `func f() cipher.AEAD`.
                self.reference(parameter_list, inner)
        if body := _field(node, "body"):
            self.evaluate(body, inner)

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

    def parameters(self, node: tree_sitter.Node, scope: Scope) -> None:
        for declaration in node.named_children:
            type_node = _field(declaration, "type")
            parameter_type = self.type_of(type_node, scope) if type_node else None
            if type_node:
                self.reference(type_node, scope)
            for name in _fields(declaration, "name"):
                scope.bind(self.text(name), Value(parameter_type))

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
            binding = scope.lookup(self.text(node))
            if binding is None:
                # A dot-imported function or variable used as a value.
                if symbol := self.dot_imported(node):
                    self.record(symbol, node)
                    return (self.catalog.field_type(symbol),)
            return (binding.type,) if isinstance(binding, Value) else ()
        if kind == "binary_expression":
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
        if kind == "call_expression":
            return self.call(node, scope)
        if kind == "selector_expression":
            return (self.selector(node, scope)[1],)
        if kind in ("parenthesized_expression", "unary_expression"):
            operand = _field(node, "operand") or node.named_children[0]
            types = self.evaluate(operand, scope)
            operator = node.children[0].type
            return (
                types if kind == "parenthesized_expression" or operator in "&*" else ()
            )
        if kind == "composite_literal":
            return self.composite_literal(node, scope)
        if kind == "type_assertion_expression":
            if operand := _field(node, "operand"):
                self.evaluate(operand, scope)
            type_node = _field(node, "type")
            if type_node is None:
                return ()
            self.reference(type_node, scope)
            return (self.type_of(type_node, scope),)
        if kind == "type_conversion_expression":
            return self.generic_call(node, scope)
        if kind == "short_var_declaration":
            self.assign(_field(node, "left"), _field(node, "right"), None, scope)
            return ()
        if kind in ("var_declaration", "const_declaration"):
            self.declarations(node, scope)
            return ()
        if kind == "type_declaration":
            self.declare_types([node], scope)
            return ()
        if kind == "range_clause":
            if right := _field(node, "right"):
                self.evaluate(right, scope)
            # Element types are not tracked; binding the names still shadows.
            self.assign(_field(node, "left"), None, None, scope)
            return ()
        if kind == "type_switch_statement":
            self.type_switch(node, scope)
            return ()
        if kind == "func_literal":
            self.function(node, scope)
            return ()
        if kind == "receive_statement":
            # `case v := <-ch:` in a select. Channel element types are not
            # tracked; binding the names still shadows.
            if right := _field(node, "right"):
                self.evaluate(right, scope)
            left = _field(node, "left")
            if any(child.type == ":=" for child in node.children):
                self.assign(left, None, None, scope)
            elif left:
                self.evaluate(left, scope)
            return ()
        if kind in TYPES:
            # `new(tls.Config)`, `make([]tls.Certificate, n)`.
            self.reference(node, scope)
            return ()
        if kind in SCOPES:
            scope = Scope(scope)
        for child in node.named_children:
            self.evaluate(child, scope)
        return ()

    def declarations(self, node: tree_sitter.Node, scope: Scope) -> None:
        """
        `var` and `const` declarations. In a group, a constant without a type
        or value repeats the previous type.
        """
        specs = node.named_children
        if specs and specs[0].type in ("var_spec_list", "const_spec_list"):
            specs = specs[0].named_children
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
            self.assign_names(names, value, declared, scope)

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
    ) -> None:
        """Evaluates the values in `right`, then binds `names` to their types."""
        values = right.named_children if right else []
        if len(values) == 1 and len(names) > 1:
            types = list(self.evaluate(values[0], scope))
        else:
            types = [next(iter(self.evaluate(value, scope)), None) for value in values]
        for index, name in enumerate(names):
            if name.type != "identifier" or self.text(name) == "_":
                continue
            value_type = declared or (types[index] if index < len(types) else None)
            scope.bind(self.text(name), Value(value_type))

    def type_switch(self, node: tree_sitter.Node, scope: Scope) -> None:
        """`switch v := x.(type)`: in a case with one type, `v` has that type."""
        if value := _field(node, "value"):
            self.evaluate(value, scope)
        alias = _field(node, "alias")
        names = alias.named_children if alias else []
        for case in node.named_children:
            if case.type not in ("type_case", "default_case"):
                continue
            inner = Scope(scope)
            types = _fields(case, "type")
            for type_node in types:
                self.reference(type_node, scope)
            case_type = self.type_of(types[0], scope) if len(types) == 1 else None
            for name in names:
                inner.bind(self.text(name), Value(case_type))
            for child in case.named_children:
                if child not in types:
                    self.evaluate(child, inner)

    def call(self, node: tree_sitter.Node, scope: Scope) -> Results:
        function = _field(node, "function")
        arguments = _field(node, "arguments")
        callee = self.callee(function, scope) if function else None
        if arguments:
            self.evaluate(arguments, scope)
        if isinstance(callee, LocalFunction):
            return callee.returns
        if isinstance(callee, Symbol):
            if self.catalog.is_type(callee):
                return (callee,)
            return self.catalog.returns(callee)
        return ()

    def generic_call(self, node: tree_sitter.Node, scope: Scope) -> Results:
        """
        Calls with explicit type arguments, e.g. `kdf.Derive[Key](x)`.
        Without type information these parse as conversions to a generic type.
        """
        type_node = _field(node, "type")
        callee = None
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
                self.record(callee, type_node)
            if arguments := _field(type_node, "type_arguments"):
                self.reference(arguments, scope)
        elif type_node is not None:
            # A conversion to a type that is not an expression: `[]byte(x)`.
            self.reference(type_node, scope)
        if operand := _field(node, "operand"):
            self.evaluate(operand, scope)
        if isinstance(callee, Symbol) and not self.catalog.is_type(callee):
            return self.catalog.returns(callee)
        return (callee,) if callee else ()

    def callee(
        self, node: tree_sitter.Node, scope: Scope
    ) -> Symbol | LocalFunction | None:
        """What a call's function expression refers to, if it is known."""
        if node.type == "identifier":
            binding = scope.lookup(self.text(node))
            if isinstance(binding, (Symbol, LocalFunction)):
                return binding
            if binding is None and (symbol := self.dot_imported(node)):
                self.record(symbol, node)
                return symbol
            return None
        if node.type == "selector_expression":
            return self.selector(node, scope)[0]
        self.evaluate(node, scope)
        return None

    def selector(
        self, node: tree_sitter.Node, scope: Scope
    ) -> tuple[Symbol | LocalFunction | None, Type | None]:
        """
        For `x.name`, returns what `name` refers to (a catalog symbol or a
        local method) and the type of its value, if known.
        """
        operand = _field(node, "operand")
        field = _field(node, "field")
        if operand is None or field is None:
            return None, None
        name = self.text(field)
        if operand.type == "identifier":
            binding = scope.lookup(self.text(operand))
            if isinstance(binding, Module):
                symbol = Symbol(name, binding.paths)
                self.record(symbol, node)
                return symbol, self.catalog.field_type(symbol)
        owner = next(iter(self.evaluate(operand, scope)), None)
        return self.member(owner, name, node)

    def member(
        self, owner: Type | None, name: str, node: tree_sitter.Node
    ) -> tuple[Symbol | LocalFunction | None, Type | None]:
        """
        The member `name` of a value of type `owner`, and its type. Records a
        site at `node` if a catalog lists the member.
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
        if self.catalog.declares(found):
            self.record(found, node)
        return found, self.catalog.field_type(found)

    def composite_literal(self, node: tree_sitter.Node, scope: Scope) -> Results:
        """`T{...}` and `&T{...}`: records the keyed fields of `T` it sets."""
        type_node = _field(node, "type")
        if type_node is not None:
            self.reference(type_node, scope)
        literal_type = self.type_of(type_node, scope) if type_node else None
        element = _element_type(type_node) if type_node else None
        if body := _field(node, "body"):
            self.literal_value(body, literal_type, element, scope)
        return (literal_type,)

    def literal_value(
        self,
        node: tree_sitter.Node,
        owner: Type | None,
        element: tree_sitter.Node | None,
        scope: Scope,
    ) -> None:
        """
        The body of a composite literal of type `owner`. Keys of a struct
        literal are its fields; elements whose type is elided (`{...}` in a
        slice literal) have the type that the type expression `element`
        denotes.
        """
        for child in node.named_children:
            value: tree_sitter.Node | None = child
            value_type = self.type_of(element, scope) if element else None
            value_element = _element_type(element) if element else None
            if child.type == "keyed_element":
                key = _field(child, "key")
                value = _field(child, "value")
                name = key.named_children[0] if key and key.named_children else None
                if element is None and name is not None and name.type == "identifier":
                    value_type = self.member(owner, self.text(name), name)[1]
                elif key is not None and not (name and name.type == "identifier"):
                    # A bare identifier is a field name, not a value.
                    self.evaluate(key, scope)
            if value is None:
                continue
            inner = value.named_children[0] if value.named_children else None
            if inner is not None and inner.type == "literal_value":
                self.literal_value(inner, value_type, value_element, scope)
            else:
                self.evaluate(value, scope)

    def dot_imported(self, node: tree_sitter.Node) -> Symbol | None:
        """
        The symbol an unbound identifier names through dot imports, which
        only bring exported (capitalised) names into scope.
        """
        name = self.text(node)
        if self.dot_imports and name[0].isupper():
            return Symbol(name, self.dot_imports)
        return None

    def record(self, symbol: Symbol, node: tree_sitter.Node) -> None:
        self.sites.append(
            UsageSite(
                target=symbol,
                text=self.text(node),
                location=Location.from_node(self.file, self.data, node),
            )
        )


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
