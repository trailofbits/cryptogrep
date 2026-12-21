"""
What TypeScript declaration files (`.d.ts`, `.d.mts`, `.d.cts`) declare,
read to build catalogs.

The module of a declaration is the one a `declare module "m" { … }` block
names; otherwise the one that the package's `package.json` maps the file
to (`exports`, `types`), with `@types/a__b` declaring `@a/b`. A file that
nothing maps is private: its names are listed where a public module
re-exports them. A file without imports or exports (a script) declares
global names, which catalogs list under the module `globalThis`.
"""

from __future__ import annotations

import json
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path, PurePosixPath

import tree_sitter

from cryptogrep.traversal import matching_files

from ...model import Definition, TypeRef
from ...treesitter import node_text
from .literals import string_value

GLOBAL = "globalThis"
DECLARATION_SUFFIXES = (".d.ts", ".d.mts", ".d.cts")
# Result types that hold a value of their first type argument: catalogs
# record a function's result unwrapped from its promise.
TRANSPARENT = frozenset({"Promise", "PromiseLike", "Readonly", "NonNullable"})
# Types with the members of their first type argument, less some:
# `Omit<DiffieHellman, "setPublicKey">`.
NARROWING = frozenset({"Omit"})
# Types that stand for no value: `T | undefined` holds a T.
NULLISH = frozenset({"null", "undefined", "void", "never"})
# Types that accept any object: a parameter of such a type has no one type.
ANY_OBJECT = frozenset({"any", "unknown", "object", "Object", "Record"})
# Type aliases are followed this many times, at most.
MAX_ALIASES = 8
CLASSES = frozenset({"class_declaration", "abstract_class_declaration"})
# Type alias values that declare a type of their own: `type JWK = { … }`
# is read as an interface. A conditional type is one only without type
# parameters, which would make it depend on its type arguments.
OWN_TYPES = frozenset({"object_type", "conditional_type"})


@dataclass(frozen=True)
class Package:
    """The `package.json` of a library: its name, and its declaration files."""

    name: str
    # Declaration file (relative, POSIX) -> the module it declares.
    modules: Mapping[str, str]


@cache
def _package(root: Path) -> Package | None:
    path = root / "package.json"
    try:
        data = json.loads(path.read_text("utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("name"), str):
        return None
    name = data["name"]
    if name.startswith("@types/"):
        # `@types/node` declares `node`, `@types/a__b` declares `@a/b`.
        bare = name.removeprefix("@types/")
        name = f"@{bare.replace('__', '/', 1)}" if "__" in bare else bare
    modules: dict[str, str] = {}
    for key in ("types", "typings"):
        if isinstance(data.get(key), str):
            modules.setdefault(_relative(data[key]), name)
    exports = data.get("exports")
    if isinstance(exports, (str, dict)):
        entries = exports if isinstance(exports, dict) else {".": exports}
        if not all(key.startswith(".") for key in entries):
            # Conditions without subpaths: the package's main entry.
            entries = {".": exports}
        for subpath, target in entries.items():
            module = name if subpath == "." else f"{name}/{subpath.removeprefix('./')}"
            for file in _declaration_targets(target):
                modules.setdefault(_relative(file), module)
    return Package(name, modules)


def _declaration_targets(target: object) -> Iterator[str]:
    """The declaration files an `exports` target names, through conditions."""
    if isinstance(target, str):
        if target.endswith(DECLARATION_SUFFIXES):
            yield target
        elif target.endswith((".js", ".mjs", ".cjs")):
            stem, _, extension = target.rpartition(".")
            yield f"{stem}.d.{'ts' if extension == 'js' else extension[:-2] + 'ts'}"
    elif isinstance(target, dict):
        if isinstance(target.get("types"), str):
            yield target["types"]
            return
        for value in target.values():
            yield from _declaration_targets(value)
    elif isinstance(target, list):
        for value in target:
            yield from _declaration_targets(value)


def _relative(path: str) -> str:
    return PurePosixPath(path.removeprefix("./")).as_posix()


def module_of(path: Path, root: Path) -> tuple[str, bool]:
    """
    The module that the declaration file at `path` declares when it is a
    module, and whether that module is private (no entry of the package
    maps it).
    """
    relative = path.relative_to(root).as_posix()
    package = _package(root)
    if package is not None and relative in package.modules:
        return package.modules[relative], False
    name = package.name if package is not None else root.name
    for suffix in DECLARATION_SUFFIXES:
        relative = relative.removesuffix(suffix)
    return f"{name}/{relative}", True


@dataclass
class _Scope:
    """
    The declarations of a module block or namespace: the names it declares
    (as catalog names, `N.X` in namespace `N`), its type aliases and type
    parameters, and what imported names refer to.
    """

    module: str
    prefix: str
    names: set[str] = field(default_factory=set)
    aliases: dict[str, tuple[tree_sitter.Node, _Scope]] = field(default_factory=dict)
    imports: dict[str, TypeRef] = field(default_factory=dict)
    namespaces: dict[str, str] = field(default_factory=dict)
    # Constants of a constructor type (`const B: new () => T`), by
    # qualified name: the type they construct.
    constructors: dict[str, tree_sitter.Node] = field(default_factory=dict)
    parent: _Scope | None = None
    parameters: frozenset[str] = frozenset()
    private: bool = False


class Definitions:
    """What one declaration file of a library rooted at `root` declares."""

    def __init__(
        self, path: Path, root: Path, data: bytes, tree: tree_sitter.Node
    ) -> None:
        self.path = path
        self.root = root
        self.data = data
        self.tree = tree
        self.found: list[Definition] = []
        self.namespaces: dict[tuple[str, str], _Scope] = {}

    def text(self, node: tree_sitter.Node) -> str:
        return node_text(self.data, node)

    def definitions(self) -> list[Definition]:
        statements = self.tree.named_children
        script = not any(
            node.type in ("import_statement", "export_statement", "import_alias")
            for node in statements
        )
        module, private = (GLOBAL, False) if script else module_of(self.path, self.root)
        top = _Scope(module, "", private=private)
        self.block(statements, top, exported=script)
        return self.found

    # Blocks and statements.

    def collect(self, statements: list[tree_sitter.Node], scope: _Scope) -> None:
        """Notes the names a block declares, before its declarations are read."""
        for statement in statements:
            node = _declaration(statement)
            kind = node.type
            name = _field(node, "name")
            if kind in (*CLASSES, "interface_declaration", "enum_declaration"):
                if name is not None:
                    scope.names.add(scope.prefix + self.text(name))
            elif kind in ("function_signature", "function_declaration"):
                if name is not None:
                    scope.names.add(scope.prefix + self.text(name))
            elif kind in ("lexical_declaration", "variable_declaration"):
                for declarator in node.named_children:
                    if (name := _field(declarator, "name")) is not None:
                        qualified = scope.prefix + self.text(name)
                        scope.names.add(qualified)
                        declared = _type(_field(declarator, "type"))
                        if declared is not None and declared.type == "constructor_type":
                            constructed = _field(declared, "type")
                            if constructed is not None:
                                scope.constructors[qualified] = constructed
            elif kind == "type_alias_declaration" and name is not None:
                value = _type(_field(node, "value"))
                if _own_type(node, value):
                    scope.names.add(scope.prefix + self.text(name))
                elif value is not None:
                    scope.aliases[self.text(name)] = (value, scope)
            elif kind == "internal_module" and name is not None:
                qualified = scope.prefix + self.text(name)
                scope.names.add(qualified)
                # A namespace's names are known before any declaration is
                # read: `webcrypto.SubtleCrypto` may be used before it.
                inner = self.namespace(qualified, scope)
                body = _field(node, "body")
                if body is not None:
                    self.collect(body.named_children, inner)
            elif kind == "import_statement":
                self.imported(node, scope)

    def block(
        self, statements: list[tree_sitter.Node], scope: _Scope, exported: bool
    ) -> None:
        """
        Reads the declarations of a block; in a module file only exported
        ones are public (`exported` is set where every one is).
        """
        self.collect(statements, scope)
        for statement in statements:
            node = statement
            public = exported
            if node.type == "export_statement":
                self.export_statement(node, scope)
                declaration = _field(node, "declaration")
                if declaration is None:
                    continue
                node, public = declaration, True
            if node.type == "ambient_declaration":
                self.ambient(node, scope, public or exported)
                continue
            if node.type == "expression_statement" and node.named_children:
                node = node.named_children[0]
            self.declaration(node, scope, public)

    def ambient(self, node: tree_sitter.Node, scope: _Scope, public: bool) -> None:
        """`declare module "m" { … }`, `declare global { … }`, `declare …`."""
        for child in node.named_children:
            if child.type == "module":
                name = _field(child, "name")
                body = _field(child, "body")
                if name is None or body is None or name.type != "string":
                    continue
                module = string_value(self.text(name))
                if module is not None:
                    self.block(body.named_children, _Scope(module, ""), exported=True)
            elif child.type == "statement_block":
                # `declare global { … }`.
                self.block(child.named_children, _Scope(GLOBAL, ""), exported=True)
            else:
                self.declaration(child, scope, public)

    def declaration(self, node: tree_sitter.Node, scope: _Scope, public: bool) -> None:
        kind = node.type
        private = scope.private or not public
        if kind in ("lexical_declaration", "variable_declaration"):
            for declarator in node.named_children:
                if (declared := _field(declarator, "name")) is None:
                    continue
                value_type = self.result(_field(declarator, "type"), scope)[0]
                self.found.append(
                    Definition(
                        scope.module,
                        scope.prefix + self.text(declared),
                        value_type=value_type,
                        private=private,
                    )
                )
            return
        name_node = _field(node, "name")
        if name_node is None:
            return
        name = scope.prefix + self.text(name_node)
        if kind in ("function_signature", "function_declaration"):
            self.function(node, name, scope, private)
        elif kind in CLASSES or kind == "interface_declaration":
            self.type_declaration(node, name, scope, private)
        elif kind == "enum_declaration":
            self.found.append(
                Definition(scope.module, name, is_type=True, private=private)
            )
            body = _field(node, "body")
            for member in [] if body is None else body.named_children:
                member_name = _field(member, "name") or member
                if member_name.type == "property_identifier":
                    self.found.append(
                        Definition(scope.module, f"{name}.{self.text(member_name)}")
                    )
        elif kind == "type_alias_declaration":
            value = _type(_field(node, "value"))
            if value is not None and _own_type(node, value):
                self.found.append(
                    Definition(scope.module, name, is_type=True, private=private)
                )
                members = value.named_children if value.type == "object_type" else []
                inner = self.with_parameters(node, scope)
                for member in members:
                    self.member(member, name, inner, private)
                return
            target = self.type_ref(value, scope) if value is not None else None
            if target is not None:
                # `type A = B`: A is B under another name.
                self.found.append(
                    Definition(
                        scope.module,
                        name,
                        is_type=True,
                        bases=(target,),
                        private=private,
                    )
                )
        elif kind == "internal_module":
            # A namespace is a type whose members are its declarations.
            self.found.append(
                Definition(scope.module, name, is_type=True, private=private)
            )
            body = _field(node, "body")
            inner = self.namespace(name, scope)
            inner.private = private
            if body is not None:
                self.block(body.named_children, inner, exported=True)

    def namespace(self, name: str, scope: _Scope) -> _Scope:
        """
        The scope of namespace `name` (qualified) in `scope`: the same one
        each time, since a namespace's declarations may be split up. Names
        are qualified, so all of a module's scopes share one set of them.
        """
        key = (scope.module, name)
        if key not in self.namespaces:
            self.namespaces[key] = _Scope(
                scope.module,
                f"{name}.",
                names=scope.names,
                parent=scope,
                private=scope.private,
            )
        return self.namespaces[key]

    def export_statement(self, node: tree_sitter.Node, scope: _Scope) -> None:
        """Re-exports: `export { a as b } from "m"`, `export * from "m"`, `export =`."""
        source = _field(node, "source")
        target = None if source is None else self.specifier_module(source)
        clause = next(
            (c for c in node.named_children if c.type == "export_clause"), None
        )
        if clause is not None:
            for item in clause.named_children:
                name = _field(item, "name")
                alias = _field(item, "alias") or name
                if item.type != "export_specifier" or name is None or alias is None:
                    continue
                original = self.text(name)
                if target is not None:
                    ref: TypeRef | None = TypeRef(target, original)
                else:
                    # `export { a }` of an import, or of a declaration of
                    # the file, which this makes public.
                    ref = scope.imports.get(original)
                    if ref is None and scope.prefix + original in scope.names:
                        ref = TypeRef(scope.module, scope.prefix + original)
                if ref is not None:
                    self.found.append(
                        Definition(scope.module, self.text(alias), reexport_of=ref)
                    )
            return
        if target is not None and not any(
            c.type == "namespace_export" for c in node.named_children
        ):
            self.found.append(
                Definition(scope.module, "*", reexport_of=TypeRef(target, "*"))
            )
            return
        children = [c for c in node.named_children if c.type == "identifier"]
        if source is None and _field(node, "declaration") is None and children:
            name = self.text(children[-1])
            module = scope.namespaces.get(name)
            if module is not None:
                # `import m = require("m"); export = m`: m's names.
                self.found.append(
                    Definition(scope.module, "*", reexport_of=TypeRef(module, "*"))
                )
            else:
                self.export_assignment(name, scope)

    def export_assignment(self, name: str, scope: _Scope) -> None:
        """
        `export = N`: the declarations of namespace N are the module's names,
        with their members. The members of a class N merged with the
        namespace are not.
        """
        prefix = f"{name}."
        renamed = []
        for definition in self.found:
            if definition.module != scope.module or not definition.name.startswith(
                prefix
            ):
                continue
            declared = definition.name.removeprefix(prefix).split(".")[0]
            if prefix + declared in scope.names:
                renamed.append(definition)
        for definition in renamed:
            self.found.append(
                Definition(
                    scope.module,
                    definition.name.removeprefix(prefix),
                    reexport_of=TypeRef(definition.module, definition.name),
                )
            )

    def imported(self, node: tree_sitter.Node, scope: _Scope) -> None:
        """What the names an `import` declaration binds refer to."""
        for clause in node.named_children:
            if clause.type != "import_require_clause":
                continue
            # `import m = require("m")`.
            source = _field(clause, "source")
            module = None if source is None else self.specifier_module(source)
            names = [c for c in clause.named_children if c.type == "identifier"]
            if module is not None and names:
                scope.namespaces[self.text(names[0])] = module
        source = _field(node, "source")
        module = None if source is None else self.specifier_module(source)
        if module is None:
            return
        for clause in node.named_children:
            if clause.type != "import_clause":
                continue
            for part in clause.named_children:
                if part.type == "namespace_import" and part.named_children:
                    scope.namespaces[self.text(part.named_children[-1])] = module
                elif part.type == "identifier":
                    scope.imports[self.text(part)] = TypeRef(module, "default")
                elif part.type == "named_imports":
                    for item in part.named_children:
                        name = _field(item, "name")
                        alias = _field(item, "alias") or name
                        if item.type == "import_specifier" and name and alias:
                            scope.imports[self.text(alias)] = TypeRef(
                                module, self.text(name)
                            )

    def specifier_module(self, node: tree_sitter.Node) -> str | None:
        """The module a specifier names: a package's, or a file's of this one."""
        specifier = string_value(self.text(node))
        if specifier is None:
            return None
        if not specifier.startswith("."):
            return specifier
        target = (self.path.parent / specifier).resolve()
        text = target.as_posix()
        for suffix in (".js", ".mjs", ".cjs"):
            if text.endswith(suffix):
                ending = {".js": ".d.ts", ".mjs": ".d.mts", ".cjs": ".d.cts"}[suffix]
                target = Path(text.removesuffix(suffix) + ending)
        if not target.name.endswith(DECLARATION_SUFFIXES):
            for candidate in (
                Path(f"{target}.d.ts"),
                target / "index.d.ts",
            ):
                if candidate.is_file():
                    target = candidate
                    break
        try:
            return module_of(target, self.root.resolve())[0]
        except ValueError:
            return None

    # Declarations.

    def function(
        self, node: tree_sitter.Node, name: str, scope: _Scope, private: bool
    ) -> None:
        inner = self.with_parameters(node, scope)
        parameters = _field(node, "parameters")
        returns, this = self.result(_field(node, "return_type"), inner)
        literals = tuple(
            (position, value, returns)
            for position, values in self.literal_parameters(parameters, inner)
            for value in values
        )
        self.found.append(
            Definition(
                scope.module,
                name,
                returns=(returns,) if returns is not None else (),
                returns_this=this,
                literal_parameters=literals,
                parameter_types=self.parameter_types(parameters, inner),
                private=private,
            )
        )

    def type_declaration(
        self, node: tree_sitter.Node, name: str, scope: _Scope, private: bool
    ) -> None:
        inner = self.with_parameters(node, scope)
        bases: list[TypeRef] = []
        for child in node.named_children:
            if child.type == "class_heritage":
                for clause in child.named_children:
                    for base in clause.named_children:
                        found = self.base_ref(base, inner)
                        if found is not None:
                            bases.append(found)
            elif child.type == "extends_type_clause":
                for base in child.named_children:
                    found = self.type_ref(base, inner)
                    if found is not None:
                        bases.append(found)
        body = _field(node, "body")
        members = [] if body is None else body.named_children
        constructors = [
            member
            for member in members
            if member.type == "method_signature"
            and (member_name := _field(member, "name")) is not None
            and self.text(member_name) == "constructor"
            and not _hidden(member, self.data)
        ]
        parameter_types = _merged(
            [
                self.parameter_types(_field(constructor, "parameters"), inner)
                for constructor in constructors
            ]
        )
        self.found.append(
            Definition(
                scope.module,
                name,
                is_type=True,
                bases=tuple(dict.fromkeys(bases)),
                parameter_types=parameter_types,
                private=private,
            )
        )
        for member in members:
            self.member(member, name, inner, private)

    def member(
        self, member: tree_sitter.Node, owner: str, scope: _Scope, private: bool
    ) -> None:
        """A method or property of a class or interface."""
        name_node = _field(member, "name")
        if name_node is None or _hidden(member, self.data):
            return
        if name_node.type not in ("property_identifier", "string"):
            return
        name = (
            string_value(self.text(name_node))
            if name_node.type == "string"
            else self.text(name_node)
        )
        if name is None or name == "constructor":
            return
        qualified = f"{owner}.{name}"
        if member.type in ("method_signature", "abstract_method_signature"):
            if any(child.type in ("get", "set") for child in member.children):
                value_type = self.result(_field(member, "return_type"), scope)[0]
                self.found.append(
                    Definition(
                        scope.module,
                        qualified,
                        value_type=value_type,
                        is_field=True,
                        private=private,
                    )
                )
                return
            self.function(member, qualified, scope, private)
        elif member.type in ("property_signature", "public_field_definition"):
            value_type = self.result(_field(member, "type"), scope)[0]
            self.found.append(
                Definition(
                    scope.module,
                    qualified,
                    value_type=value_type,
                    is_field=True,
                    private=private,
                )
            )

    def with_parameters(self, node: tree_sitter.Node, scope: _Scope) -> _Scope:
        """`scope` with the type parameters of `node` (which name no type)."""
        parameters = _field(node, "type_parameters")
        if parameters is None:
            return scope
        names = frozenset(
            self.text(name)
            for parameter in parameters.named_children
            if (name := _field(parameter, "name")) is not None
        )
        return _Scope(
            scope.module,
            scope.prefix,
            names=scope.names,
            aliases=scope.aliases,
            imports=scope.imports,
            namespaces=scope.namespaces,
            constructors=scope.constructors,
            parent=scope.parent,
            parameters=scope.parameters | names,
            private=scope.private,
        )

    # Types.

    def result(
        self, annotation: tree_sitter.Node | None, scope: _Scope
    ) -> tuple[TypeRef | None, bool]:
        """
        The type a result or a field has, and whether it is `this`:
        `Promise<T>` is T, `T | undefined` is T, other unions are unknown.
        """
        node = _type(annotation)
        if node is None:
            return None, False
        for _ in range(MAX_ALIASES):
            if node.type == "this_type":
                return None, True
            if node.type == "union_type":
                members = [m for m in _union(node) if not self.nullish(m)]
                if len(members) != 1:
                    return None, False
                node = members[0]
                continue
            if node.type == "generic_type":
                name = _field(node, "name")
                arguments = _field(node, "type_arguments")
                text = "" if name is None else self.text(name)
                if (
                    text in TRANSPARENT
                    and arguments is not None
                    and arguments.named_children
                    and self.resolve(text, scope) == TypeRef(GLOBAL, text)
                ):
                    node = arguments.named_children[0]
                    continue
            break
        return self.type_ref(node, scope), False

    def nullish(self, node: tree_sitter.Node) -> bool:
        return node.type in ("literal_type", "predefined_type") and (
            self.text(node).strip() in NULLISH
        )

    def type_ref(self, node: tree_sitter.Node | None, scope: _Scope) -> TypeRef | None:
        """
        The type a named type expression refers to: `T`, `ns.T`, `G<…>`, and
        `T` for `Omit<T, …>`.
        """
        node = _type(node)
        if node is None:
            return None
        if node.type == "generic_type":
            name = _field(node, "name")
            arguments = _field(node, "type_arguments")
            if name is None:
                return None
            text = self.text(name)
            if (
                text in NARROWING
                and arguments is not None
                and arguments.named_children
                and self.resolve(text, scope) == TypeRef(GLOBAL, text)
            ):
                return self.type_ref(arguments.named_children[0], scope)
            node = name
        if node.type in ("type_identifier", "identifier"):
            return self.resolve(self.text(node), scope)
        if node.type in ("nested_type_identifier", "member_expression"):
            parts = self.text(node).replace(" ", "").split(".")
            return self.resolve_path(parts, scope)
        return None

    def base_ref(self, node: tree_sitter.Node, scope: _Scope) -> TypeRef | None:
        """
        The type a class extends: the type that a constant of a constructor
        type constructs (`class C extends B`, `const B: new () => T`), or
        the type `node` names.
        """
        if node.type == "identifier":
            current: _Scope | None = scope
            while current is not None:
                constructed = current.constructors.get(current.prefix + self.text(node))
                if constructed is not None:
                    return self.type_ref(constructed, current)
                current = current.parent
        return self.type_ref(node, scope)

    def resolve(self, name: str, scope: _Scope) -> TypeRef | None:
        """
        A simple type name: a type parameter (no type), a declaration of an
        enclosing namespace or of the module, an import, or a global name.
        """
        if name in scope.parameters:
            return None
        current: _Scope | None = scope
        while current is not None:
            qualified = current.prefix + name
            if qualified in current.names:
                return TypeRef(current.module, qualified)
            if name in current.imports:
                return current.imports[name]
            if name in current.aliases:
                alias, alias_scope = current.aliases[name]
                target = self.type_ref(alias, alias_scope)
                if target is not None and target != TypeRef(current.module, name):
                    return target
                return None
            current = current.parent
        return TypeRef(GLOBAL, name)

    def resolve_path(self, parts: list[str], scope: _Scope) -> TypeRef | None:
        """`ns.T`: a namespace import's module, or a namespace of the file."""
        current: _Scope | None = scope
        while current is not None:
            if parts[0] in current.namespaces:
                return TypeRef(current.namespaces[parts[0]], ".".join(parts[1:]))
            qualified = current.prefix + ".".join(parts)
            if qualified in current.names:
                return TypeRef(current.module, qualified)
            if parts[0] in current.imports:
                ref = current.imports[parts[0]]
                return TypeRef(ref.module, ".".join([ref.name, *parts[1:]]))
            current = current.parent
        return TypeRef(GLOBAL, ".".join(parts))

    def literal_parameters(
        self, parameters: tree_sitter.Node | None, scope: _Scope
    ) -> list[tuple[int, tuple[str, ...]]]:
        """The positions of parameters that take fixed strings, with the strings."""
        found: list[tuple[int, tuple[str, ...]]] = []
        for position, parameter in enumerate(_parameters(parameters), 1):
            strings = self.strings(_field(parameter, "type"), scope)
            if strings:
                found.append((position, strings))
        return found

    def strings(
        self, annotation: tree_sitter.Node | None, scope: _Scope, depth: int = 0
    ) -> tuple[str, ...]:
        """The strings a type of string literals (or an alias of one) allows."""
        node = _type(annotation)
        if node is None or depth > MAX_ALIASES:
            return ()
        if node.type == "literal_type":
            value = node.named_children[0] if node.named_children else None
            if value is not None and value.type == "string":
                text = string_value(self.text(value))
                return () if text is None else (text,)
            return ()
        if node.type == "union_type":
            found: list[str] = []
            for member in _union(node):
                if self.nullish(member):
                    continue
                strings = self.strings(member, scope, depth + 1)
                if not strings:
                    return ()
                found += strings
            return tuple(found)
        if node.type == "type_identifier":
            alias = self.alias(self.text(node), scope)
            if alias is not None:
                return self.strings(alias[0], alias[1], depth + 1)
        return ()

    def alias(self, name: str, scope: _Scope) -> tuple[tree_sitter.Node, _Scope] | None:
        current: _Scope | None = scope
        while current is not None:
            if current.prefix + name in current.names:
                return None
            if name in current.aliases:
                return current.aliases[name]
            current = current.parent
        return None

    def parameter_types(
        self, parameters: tree_sitter.Node | None, scope: _Scope
    ) -> tuple[frozenset[TypeRef] | None, ...]:
        """The object types each parameter accepts (see `Definition`)."""
        return tuple(
            self.accepted(_field(parameter, "type"), scope)
            for parameter in _parameters(parameters)
        )

    def accepted(
        self, annotation: tree_sitter.Node | None, scope: _Scope, depth: int = 0
    ) -> frozenset[TypeRef] | None:
        """
        The named object types a parameter's type accepts; none for strings,
        numbers, functions and arrays; None where any object may be passed.
        """
        node = _type(annotation)
        if node is None or depth > MAX_ALIASES:
            return None
        kind = node.type
        if kind in ("literal_type", "function_type", "array_type", "tuple_type"):
            return frozenset()
        if kind == "predefined_type":
            return None if self.text(node).strip() in ANY_OBJECT else frozenset()
        if kind in ("union_type", "intersection_type"):
            members = _union(node) if kind == "union_type" else _intersection(node)
            found: set[TypeRef] = set()
            for member in members:
                inner = _type(member)
                if (
                    kind == "intersection_type"
                    and inner
                    and inner.type == "object_type"
                ):
                    # `Options & { algorithm: "none" }` takes an Options.
                    continue
                accepted = self.accepted(member, scope, depth + 1)
                if accepted is None:
                    return None
                found |= accepted
            return frozenset(found)
        if kind == "type_identifier":
            name = self.text(node)
            if name in scope.parameters or name in ANY_OBJECT:
                return None
            alias = self.alias(name, scope)
            if alias is not None:
                return self.accepted(alias[0], alias[1], depth + 1)
        if kind == "generic_type":
            name_node = _field(node, "name")
            if name_node is not None and self.text(name_node) in ANY_OBJECT:
                return None
        if kind in ("type_identifier", "nested_type_identifier", "generic_type"):
            ref = self.type_ref(node, scope)
            return None if ref is None else frozenset({ref})
        return None


def _field(node: tree_sitter.Node, name: str) -> tree_sitter.Node | None:
    return node.child_by_field_name(name)


def _merged(
    overloads: list[tuple[frozenset[TypeRef] | None, ...]],
) -> tuple[frozenset[TypeRef] | None, ...]:
    """The object types each parameter accepts in any of a constructor's overloads."""
    length = max((len(types) for types in overloads), default=0)
    merged: list[frozenset[TypeRef] | None] = []
    for index in range(length):
        found: frozenset[TypeRef] | None = frozenset()
        for types in overloads:
            if index < len(types):
                accepted = types[index]
                found = None if found is None or accepted is None else found | accepted
        merged.append(found)
    return tuple(merged)


def _declaration(node: tree_sitter.Node) -> tree_sitter.Node:
    """A statement without the `export`, `declare` or namespace wrapper."""
    while True:
        if node.type == "export_statement":
            inner = _field(node, "declaration")
        elif node.type == "ambient_declaration":
            inner = node.named_children[0] if node.named_children else None
            if inner is not None and inner.type in ("module", "statement_block"):
                return node
        elif node.type == "expression_statement" and node.named_children:
            inner = node.named_children[0]
            if inner.type != "internal_module":
                return node
        else:
            return node
        if inner is None:
            return node
        node = inner


def _hidden(member: tree_sitter.Node, data: bytes) -> bool:
    """Whether a member is private: `private x`, `#x`."""
    name = _field(member, "name")
    if name is not None and name.type == "private_property_identifier":
        return True
    return any(
        child.type == "accessibility_modifier" and node_text(data, child) == "private"
        for child in member.children
    )


def _own_type(alias: tree_sitter.Node, value: tree_sitter.Node | None) -> bool:
    """Whether the type alias `alias`, of type `value`, declares a type of its own."""
    if value is None or value.type not in OWN_TYPES:
        return False
    return value.type != "conditional_type" or _field(alias, "type_parameters") is None


def _type(node: tree_sitter.Node | None) -> tree_sitter.Node | None:
    """A type expression without annotation and brackets around it."""
    while node is not None and node.type in (
        "type_annotation",
        "parenthesized_type",
        "readonly_type",
    ):
        children = node.named_children
        node = children[0] if children else None
    return node


def _union(node: tree_sitter.Node) -> list[tree_sitter.Node]:
    members: list[tree_sitter.Node] = []
    pending = [node]
    while pending:
        current = pending.pop()
        current = _type(current) or current
        if current.type == "union_type":
            pending.extend(reversed(current.named_children))
        else:
            members.append(current)
    return members


def _intersection(node: tree_sitter.Node) -> list[tree_sitter.Node]:
    members: list[tree_sitter.Node] = []
    pending = [node]
    while pending:
        current = pending.pop()
        current = _type(current) or current
        if current.type == "intersection_type":
            pending.extend(reversed(current.named_children))
        else:
            members.append(current)
    return members


def _parameters(node: tree_sitter.Node | None) -> list[tree_sitter.Node]:
    """The positional parameters of a list, up to a rest parameter."""
    found: list[tree_sitter.Node] = []
    for parameter in [] if node is None else node.named_children:
        if parameter.type not in ("required_parameter", "optional_parameter"):
            continue
        pattern = _field(parameter, "pattern")
        if pattern is not None and pattern.type == "rest_pattern":
            break
        if pattern is not None and pattern.type == "this":
            continue
        found.append(parameter)
    return found


def module_files(root: Path, module: str) -> list[Path]:
    """The declaration files under `root` that declare `module`."""
    found: list[Path] = []
    markers = (f'declare module "{module}"', f"declare module '{module}'")
    for path in sorted(matching_files(root, "*.d.*ts")):
        if not path.name.endswith(DECLARATION_SUFFIXES) or not path.is_file():
            continue
        try:
            text = path.read_text("utf-8", errors="replace")
        except OSError:
            continue
        if any(marker in text for marker in markers):
            found.append(path)
            continue
        package_root = _package_root(path, root)
        if package_root is not None:
            declared, private = module_of(path, package_root)
            if declared == module and not private:
                found.append(path)
    return found


def _package_root(path: Path, root: Path) -> Path | None:
    """The nearest directory above `path`, within `root`, with a `package.json`."""
    for directory in path.parents:
        if (directory / "package.json").is_file():
            return directory
        if directory == root:
            break
    return None
