"""Public Rust declarations, inherent methods and explicit re-exports."""

from __future__ import annotations

from dataclasses import dataclass
from functools import cached_property
from pathlib import Path

from tree_sitter import Node

from ...model import Definition, TypeRef
from ...plugin import LanguagePlugin
from ...treesitter import node_text
from .names import ITEMS, Parts, has_path_attribute, imports, path_of, regular_path


def module_path(
    module: Parts, path: Parts, aliases: dict[str, Parts], crate: Parts
) -> Parts:
    """Resolve a path relative to the module containing its declaration."""
    seen = set()
    while path and path[0] in aliases:
        head = path[0]
        if head in seen:
            return ()
        seen.add(head)
        target = aliases[head]
        if target and target[0] == head:
            break
        path = target + path[1:]
    if path and path[0] == "":
        return path[1:]
    if path and path[0] == "crate":
        return crate + path[1:]
    if path and path[0] == "self":
        return module + path[1:]
    # A bare leading name in a qualified Rust 2018+ path can name an
    # external crate. Local modules are bound to self::name below.
    if len(path) > 1 and path[0] != "super":
        return path
    while path and path[0] == "super":
        if module == crate:
            return ()
        module, path = module[:-1], path[1:]
    return module + path


def public(data: bytes, item: Node) -> bool:
    return any(
        c.type == "visibility_modifier" and node_text(data, c) == "pub"
        for c in item.named_children
    )


def bindings(data: bytes, body: Node) -> dict[str, Parts]:
    names = {
        alias: path
        for item in body.named_children
        if item.type in {"use_declaration", "extern_crate_declaration"}
        for alias, path in imports(data, item)
        if alias != "*"
    }
    for item in body.named_children:
        if item.type == "mod_item" and (field := item.child_by_field_name("name")):
            name = node_text(data, field).removeprefix("r#")
            names[name] = ("self", name)
    return names


@dataclass
class Module:
    file: Path
    data: bytes
    body: Node
    private: bool

    @cached_property
    def aliases(self) -> dict[str, Parts]:
        return bindings(self.data, self.body)

    @cached_property
    def types(self) -> set[str]:
        return {
            node_text(self.data, field).removeprefix("r#")
            for item in self.body.named_children
            if item.type in {"struct_item", "enum_item", "union_item", "type_item"}
            and public(self.data, item)
            and (field := item.child_by_field_name("name"))
        }

    @cached_property
    def exports(self) -> set[str]:
        names = {
            alias
            for item in self.body.named_children
            if item.type == "use_declaration" and public(self.data, item)
            for alias, _ in imports(self.data, item)
            if alias != "*"
        }
        return names | {
            name for name, item in self.children.items() if public(self.data, item)
        }

    @cached_property
    def children(self) -> dict[str, Node]:
        return {
            node_text(self.data, name).removeprefix("r#"): item
            for item in self.body.named_children
            if item.type == "mod_item"
            and (name := item.child_by_field_name("name"))
            and not has_path_attribute(self.data, item)
        }


class Modules:
    """Follow declarations from the crate root, reading each needed module once."""

    def __init__(
        self,
        plugin: LanguagePlugin,
        root: Path,
        path: Path,
        module: Parts,
        crate: Parts,
        grammar: str | None,
    ) -> None:
        self.plugin = plugin
        self.root = root
        self.crate = crate
        self.grammar = grammar
        entries = (root / "lib.rs", root / "main.rs", root / "mod.rs")
        source = next(
            (p for p in entries if regular_path(root, p) and p.is_file()), None
        )
        # Standalone type sources need not have a crate root.
        self.base = crate if source else module
        file = source or path
        data, tree, _ = plugin.parse(file, grammar)
        self.loaded = {self.base: Module(file, data, tree.root_node, False)}

    def get(self, parts: Parts) -> Module | None:
        if parts[: len(self.base)] != self.base:
            return None
        parent = self.loaded[self.base]
        for index in range(len(self.base), len(parts)):
            path = parts[: index + 1]
            if path in self.loaded:
                parent = self.loaded[path]
                continue
            item = parent.children.get(parts[index])
            if not item:
                return None
            private = parent.private or not public(parent.data, item)
            if inline := item.child_by_field_name("body"):
                parent = Module(parent.file, parent.data, inline, private)
            else:
                directory = self.root.joinpath(*path[len(self.crate) :])
                files = (directory.with_suffix(".rs"), directory / "mod.rs")
                source = next(
                    (p for p in files if regular_path(self.root, p) and p.is_file()),
                    None,
                )
                if not source:
                    return None
                data, tree, _ = self.plugin.parse(source, self.grammar)
                parent = Module(source, data, tree.root_node, private)
            self.loaded[path] = parent
        return parent

    def resolve(self, target: Parts, *, owner: bool = False) -> Parts | None:
        """Find the declared module or method owner, following explicit re-exports."""
        seen = set()
        while target:
            for index in range(len(self.base), len(target)):
                prefix, name = target[:index], target[index]
                parent = self.get(prefix)
                if not parent:
                    return None
                if owner and index == len(target) - 1 and name in parent.types:
                    return target
                if name in parent.children:
                    continue
                if name not in parent.exports or (prefix, name) in seen:
                    return None
                seen.add((prefix, name))
                path = module_path(prefix, (name,), parent.aliases, self.crate)
                if not path:
                    return None
                target = path + target[index + 1 :]
                break
            else:
                return None if owner else target
        return None

    def reexport(self, target: Parts, alias: Parts, private: bool) -> list[Definition]:
        """A module alias also exposes every public submodule under the new path."""
        found = []
        trail: frozenset[Parts] = frozenset()
        pending = [(target, alias, trail)]
        while pending:
            path, dest, trail = pending.pop()
            source = self.resolve(path)
            if not source or source in trail or not (module := self.get(source)):
                continue
            found.append(
                Definition(
                    "/".join(dest),
                    "*",
                    reexport_of=TypeRef("/".join(source), "*"),
                    private=private,
                )
            )
            for name in sorted(module.exports):
                pending.append((source + (name,), dest + (name,), trail | {source}))
        return found


def definitions(
    plugin: LanguagePlugin,
    root: Path,
    path: Path,
    module: Parts,
    crate: Parts,
    grammar: str | None,
) -> list[Definition]:
    tree = Modules(plugin, root, path, module, crate, grammar)
    source = tree.get(module)
    if not source or source.file != path:
        return []
    data = source.data
    found = []
    pending: list[tuple[Node, Parts, Parts, bool, dict[str, Parts]]] = [
        (source.body, module, (), source.private, {})
    ]
    while pending:
        body, parts, owner, private, aliases = pending.pop()
        # An impl's methods belong to the type, but names in their signatures
        # are looked up where the impl was written.
        current = "/".join(owner[:-1] if owner else parts)
        if not owner:
            aliases = bindings(data, body)
        for item in body.named_children:
            if item.type == "impl_item" and not item.child_by_field_name("trait"):
                target = path_of(data, item.child_by_field_name("type"))
                methods = item.child_by_field_name("body")
                if target and methods:
                    resolved = module_path(parts, target, aliases, crate)
                    if declared := tree.resolve(resolved, owner=True):
                        pending.append((methods, parts, declared, private, aliases))
                continue
            visible = public(data, item)
            if not visible and item.type != "mod_item":
                continue
            if item.type == "use_declaration":
                for alias, imported in imports(data, item):
                    target = module_path(parts, imported, aliases, crate)
                    if target:
                        dest = parts if alias == "*" else (*parts, alias)
                        if exports := tree.reexport(target, dest, private):
                            found.extend(exports)
                            continue
                    if alias == "*":
                        target += ("*",)
                    if target:
                        ref = TypeRef("/".join(target[:-1]), target[-1])
                        found.append(
                            Definition(current, alias, reexport_of=ref, private=private)
                        )
                continue
            field = item.child_by_field_name("name")
            if not field:
                continue
            name = node_text(data, field).removeprefix("r#")
            if item.type == "mod_item" and (nested := item.child_by_field_name("body")):
                # A private module may supply public items through a re-export.
                pending.append(
                    (nested, parts + (name,), (), private or not visible, {})
                )
            elif item.type in ITEMS:
                is_type = item.type not in {
                    "function_item",
                    "static_item",
                    "const_item",
                }
                returns = ()
                result = path_of(data, item.child_by_field_name("return_type"))
                if result == ("Self",) and owner:
                    returns = (TypeRef(current, owner[-1]),)
                elif result and (target := module_path(parts, result, aliases, crate)):
                    returns = (TypeRef("/".join(target[:-1]), target[-1]),)
                if owner:
                    name = owner[-1] + "::" + name
                found.append(
                    Definition(
                        current, name, is_type=is_type, returns=returns, private=private
                    )
                )
    return found
