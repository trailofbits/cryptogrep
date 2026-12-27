"""Resolve Rust paths before looking up a single canonical catalog symbol."""

from __future__ import annotations

import stat
import sys
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from tree_sitter import Node

from ...catalog import Catalog
from ...model import SourceFile, Symbol
from ...plugin import LanguagePlugin
from ...remote import GitOrigin
from ...treesitter import matches, node_text, unparenthesized

Parts = tuple[str, ...]
ITEMS = {
    "function_item",
    "struct_item",
    "enum_item",
    "trait_item",
    "const_item",
    "static_item",
    "union_item",
    "type_item",
}


def path_of(data: bytes, node: Node | None) -> Parts:
    """Read identifiers, ignoring whitespace, comments and type arguments."""
    names = []
    while node is not None:
        if node.type in {"generic_type", "generic_function"}:
            node = node.child_by_field_name("type") or node.child_by_field_name(
                "function"
            )
        elif node.type in {"scoped_identifier", "scoped_type_identifier"}:
            name = node.child_by_field_name("name")
            if not name:
                return ()
            names.append(node_text(data, name).removeprefix("r#"))
            node = node.child_by_field_name("path")
            if node is None:
                names.append("")
        elif node.type in {"identifier", "type_identifier", "self", "super", "crate"}:
            names.append(node_text(data, node).removeprefix("r#"))
            break
        else:
            return ()
    return tuple(reversed(names))


def imports(data: bytes, node: Node) -> Iterator[tuple[str, Parts]]:
    """Expand a use tree, including nested groups, self and renames."""
    if node.type == "extern_crate_declaration":
        crate = path_of(data, node.child_by_field_name("name"))
        alias = path_of(data, node.child_by_field_name("alias")) or crate
        if alias and alias[0] != "_":
            yield alias[0], ("", *crate)
        return
    argument = node.child_by_field_name("argument")
    if not argument:
        return
    pending: list[tuple[Node, Parts]] = [(argument, ())]
    while pending:
        item, prefix = pending.pop()
        if item.type == "scoped_use_list":
            group = item.child_by_field_name("list")
            name = item.child_by_field_name("path")
            path = path_of(data, name) if name else ("",)
            if group and path:
                pending.append((group, prefix + path))
        elif item.type == "use_list":
            pending.extend((child, prefix) for child in reversed(item.named_children))
        elif item.type == "use_wildcard":
            yield "*", prefix + path_of(data, next(iter(item.named_children), None))
        else:
            alias = item.child_by_field_name("alias")
            name = item.child_by_field_name("path") if alias else item
            parts = path_of(data, name)
            if parts:
                full = prefix if prefix and parts == ("self",) else prefix + parts
                local = node_text(data, alias).removeprefix("r#") if alias else full[-1]
                if local != "_":
                    yield local, full


@dataclass
class Names:
    """One module or block. Only blocks inherit unqualified names."""

    directory: Path
    data: bytes
    parent: Names | None = None
    enclosing: Names | None = None
    aliases: dict[str, list[Parts]] = field(default_factory=dict)
    globs: list[tuple[Parts, bool]] = field(default_factory=list)
    modules: dict[str, Node] = field(default_factory=dict)
    children: dict[str, Names] = field(default_factory=dict)
    public: set[str] = field(default_factory=set)
    values: set[str] = field(default_factory=set)

    def module(self) -> Names:
        scope = self
        while scope.enclosing:
            scope = scope.enclosing
        return scope


class Resolver:
    def __init__(
        self, plugin: LanguagePlugin, file: SourceFile, data: bytes, root: Node
    ) -> None:
        self.plugin = plugin
        self.path = path = file.path
        self.dependencies: dict[Path, str | None] = {path: plugin.digest(data)}
        self.items: dict[int, list[Node]] = {}
        self.writes: list[tuple[int, str]] = []
        self.index(root, data)
        self.writes.sort()
        directory = path.parent
        if path.stem not in {"lib", "main", "mod"}:
            directory /= path.stem
        # Bound parent lookup to the nearest src tree, and always to the
        # checkout for a remote scan. Standalone files can use sibling roots.
        self.base = next((d for d in path.parents if d.name == "src"), path.parent)
        if isinstance(file.origin, GitOrigin) and not self.base.is_relative_to(
            file.origin.root
        ):
            self.base = path.parent
        self.crate: Names | None = None
        self.root = Names(directory, data)
        self.populate(self.root, root, data)

        if (
            path.stem in {"lib", "main"}
            and path.parent != self.base
            and self.crate_root() is not self.root
        ):
            # A nested module can itself be called lib or main.
            self.root.directory /= path.stem

    def index(self, root: Node, data: bytes | None = None) -> None:
        for capture in matches(self.plugin.queries["rust"], root):
            if "write" in capture:
                if data is not None:
                    target = unparenthesized(capture["write"][0])
                    if target.type == "identifier":
                        name = node_text(data, target).removeprefix("r#")
                        self.writes.append((target.start_byte, name))
                continue
            item = (capture.get("import") or capture["module"])[0]
            if item.parent:
                self.items.setdefault(item.parent.id, []).append(item)

    def populate(self, scope: Names, body: Node, data: bytes) -> None:
        for item in self.items.get(body.id, []):
            if item.type == "mod_item":
                name = item.child_by_field_name("name")
                if name:
                    scope.modules[node_text(data, name).removeprefix("r#")] = item
                continue
            public = any(c.type == "visibility_modifier" for c in item.named_children)
            for local, path in imports(data, item):
                if local == "*":
                    if path:
                        scope.globs.append((path, public))
                    continue
                scope.aliases.setdefault(local, []).append(path)
                if public:
                    scope.public.add(local)
        for child in body.named_children:
            if child.type in ITEMS and (name := child.child_by_field_name("name")):
                local = node_text(data, name).removeprefix("r#")
                if any(c.type == "visibility_modifier" for c in child.named_children):
                    scope.public.add(local)
                if child.type in {"function_item", "static_item", "const_item"}:
                    scope.values.add(local)
                elif child.type == "type_item":
                    path = path_of(data, child.child_by_field_name("type"))
                    scope.aliases[local] = [path] if path else []
                else:
                    scope.aliases[local] = []

    def block(self, outer: Names, body: Node, data: bytes) -> Names:
        scope = Names(outer.directory, data, enclosing=outer)
        self.populate(scope, body, data)
        return scope

    def read(self, path: Path, module: Names) -> bool:
        if not regular_path(self.base, path):
            return False
        if not path.is_file():
            self.dependencies[path] = None
            return False
        parsed = self.plugin.parse(path)
        module.data = parsed.data
        self.dependencies[path] = self.plugin.digest(parsed.data)
        self.index(parsed.tree.root_node)
        self.populate(module, parsed.tree.root_node, parsed.data)
        return True

    def child(self, parent: Names, name: str) -> Names:
        """Only inspect declared children, never arbitrary paths from attributes."""
        if name in parent.children:
            return parent.children[name]
        item = parent.modules[name]
        child = parent.children[name] = Names(
            parent.directory / name, parent.data, parent=parent
        )
        body = item.child_by_field_name("body")
        if body:
            self.populate(child, body, parent.data)
        elif name.isidentifier() and not has_path_attribute(parent.data, item):
            if not self.read(parent.directory / f"{name}.rs", child):
                self.read(child.directory / "mod.rs", child)
        return child

    def crate_root(self) -> Names:
        """Attach the scanned module only when a unique root declares its path."""
        if self.crate is not None:
            return self.crate
        self.crate = self.root
        parts = self.path.relative_to(self.base).with_suffix("").parts
        if parts in {("lib",), ("main",)}:
            return self.crate
        if parts[-1] == "mod":
            parts = parts[:-1]
        if not parts:
            return self.crate
        owners = []
        for name in ("lib.rs", "main.rs"):
            candidate = Names(self.base, b"")
            if not self.read(self.base / name, candidate):
                continue
            current = candidate
            for segment in parts[:-1]:
                if segment not in current.modules:
                    break
                current = self.child(current, segment)
            else:
                item = current.modules.get(parts[-1])
                if (
                    item
                    and not item.child_by_field_name("body")
                    and not has_path_attribute(current.data, item)
                ):
                    owners.append((candidate, current))
        if len(owners) == 1:
            self.crate, parent = owners[0]
            self.root.parent = parent
            parent.children[parts[-1]] = self.root
        return self.crate

    def resolve(self, scope: Names, path: Parts, catalog: Catalog) -> Symbol | None:
        """Only report a unique catalog match in the innermost matching scope."""
        hits = self.lookup(scope, path, catalog)
        return next(iter(hits)) if len(hits) == 1 else None

    def lookup(
        self, scope: Names, path: Parts, catalog: Catalog, glob: Parts = ()
    ) -> set[Symbol | None]:
        """Try each expansion of a name shared by a function and a module.

        A glob is tried once, with the requested suffix in glob. An empty
        result allows lookup to continue in an outer block. A local item
        exported by the glob shadows outer bindings even when it names no
        catalog symbol, represented by None.
        """
        trail: frozenset[tuple[int, str]] = frozenset()
        pending = [(scope, path, trail)]
        seen: set[tuple[int, Parts]] = set()
        hits: set[Symbol | None] = set()
        bound = False
        while pending:
            current, parts, trail = pending.pop()
            state = (id(current), parts)
            if state in seen:
                continue
            seen.add(state)
            local = exported = False
            while parts:
                head, tail = parts[0], parts[1:]
                if head == "":
                    if symbol := symbol_for(catalog, tail):
                        hits.add(symbol)
                    break
                if head in {"crate", "self", "super"}:
                    current = self.crate_root() if head == "crate" else current.module()
                    if head == "super":
                        if current is self.root:
                            self.crate_root()
                        if not current.parent:
                            break
                        current = current.parent
                    local = True
                    parts = tail
                    continue
                if parts == glob and head in current.public:
                    bound = True
                if not tail and head in current.values:
                    break
                if head in current.modules and tail:
                    current = self.child(current, head)
                    exported = local = True
                    parts = tail
                    continue
                if head in current.aliases:
                    if exported and head not in current.public:
                        break
                    key = (id(current), head)
                    if key in trail:
                        break
                    targets = current.aliases[head]
                    # Importing a function only binds the value namespace.
                    # An outer module with its name can still qualify a path.
                    if (
                        tail
                        and current.enclosing
                        and targets
                        and all(
                            (target_symbol := symbol_for(catalog, t))
                            and not catalog.is_type(target_symbol)
                            for t in targets
                        )
                    ):
                        current = current.enclosing
                        continue
                    for target in targets:
                        # In `use m; use m::m;` the second m is a value
                        # imported through the module of the same name.
                        if target[0] == head:
                            for module in targets:
                                if module[0] != head:
                                    expanded = module + target[1:] + tail
                                    pending.append((current, expanded, trail | {key}))
                            target = ("", *target)
                        pending.append((current, target + tail, trail | {key}))
                    break
                if not glob and current.globs:
                    matches = set()
                    for prefix, public in current.globs:
                        if public or not exported:
                            matches.update(
                                self.lookup(current, prefix + parts, catalog, parts)
                            )
                    if matches:
                        hits.update(matches)
                        break
                if current.enclosing and not local:
                    current = current.enclosing
                    continue
                if not local and (symbol := symbol_for(catalog, parts)):
                    hits.add(symbol)
                break
        if bound and not hits:
            hits.add(None)
        return hits


def regular_path(base: Path, path: Path) -> bool:
    """Keep module discovery under its source tree without following links."""
    if not path.is_relative_to(base) or ".." in path.relative_to(base).parts:
        return False
    current = base
    for part in path.relative_to(base).parts:
        current /= part
        try:
            info = current.lstat()
        except (FileNotFoundError, NotADirectoryError):
            return True
        if stat.S_ISLNK(info.st_mode) or (
            sys.platform == "win32"
            and info.st_reparse_tag == stat.IO_REPARSE_TAG_MOUNT_POINT
        ):
            return False
        if current == path and not stat.S_ISREG(info.st_mode):
            return False
    return True


def has_path_attribute(data: bytes, item: Node) -> bool:
    attrs = item.child_by_field_name("attributes")
    if attrs:
        for attr in attrs.named_children:
            if any(
                child.type == "identifier" and node_text(data, child) == "path"
                for entry in attr.named_children
                for child in entry.named_children
            ):
                return True
    return False


def symbol_for(catalog: Catalog, parts: Parts) -> Symbol | None:
    """Split a path at the module boundary defined by the catalog."""
    for i in range(len(parts) - 1, 0, -1):
        symbol = Symbol("::".join(parts[i:]), frozenset({"/".join(parts[:i])}))
        if catalog.declares(symbol):
            return symbol
    return None
