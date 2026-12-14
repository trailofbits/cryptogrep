"""
The names a Java file imports, and the resolution of type names that the
file itself cannot answer: imports, the file's own package and the
on-demand imports.
"""

from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path

import tree_sitter

from ...catalog import Catalog
from ...model import Symbol
from ...scopes import find_member
from ...treesitter import matches, node_text

# Between a type and its members, and between nested types.
SEPARATOR = "."
# The package every Java file imports on demand.
JAVA_LANG = "java.lang"
SPACE = re.compile(r"\s+")


class Names:
    """
    The package and imports of one Java file. Type names are resolved
    against `catalog`; `siblings` caches, for the scan, whether a file of a
    package exists next to the scanned file and its digest (None if absent),
    and `dependencies` records each one this file looked at.
    """

    def __init__(
        self,
        path: Path,
        data: bytes,
        root: tree_sitter.Node,
        query: tree_sitter.Query,
        catalog: Catalog,
        siblings: dict[Path, str | None],
    ) -> None:
        self.path = path
        self.catalog = catalog
        self.siblings = siblings
        self.package = ""
        # Simple name -> the dotted name a single-type import names.
        self.single_type: dict[str, str] = {}
        # Packages (or types, for their nested types) imported on demand.
        self.on_demand: list[str] = []
        # Simple name -> (dotted type, member) of single static imports.
        self.static_single: dict[str, list[tuple[str, str]]] = {}
        # Dotted types whose static members are imported on demand.
        self.static_on_demand: list[str] = []
        self.dependencies: dict[Path, str | None] = {}
        self._types: dict[str, Symbol | None] = {}
        for captures in matches(query, root):
            for node in captures.get("package", []):
                name = _dotted_child(data, node)
                if name is not None:
                    self.package = name
            for node in captures.get("import", []):
                self._import(data, node)

    def _import(self, data: bytes, node: tree_sitter.Node) -> None:
        name = _dotted_child(data, node)
        if name is None:
            return
        static = any(child.type == "static" for child in node.children)
        on_demand = any(child.type == "asterisk" for child in node.children)
        if static and on_demand:
            self.static_on_demand.append(name)
        elif static:
            owner, _, member = name.rpartition(".")
            self.static_single.setdefault(member, []).append((owner, member))
        elif on_demand:
            self.on_demand.append(name)
        else:
            self.single_type[name.rpartition(".")[2]] = name

    def resolve_dotted(self, dotted: str) -> Symbol:
        """
        The type a fully qualified name names. The syntax does not say where
        the package ends (`java.security.KeyStore.PrivateKeyEntry`), so the
        first split whose type a catalog declares wins, the shortest
        package first; if none, the last segment in the package before it.
        """
        parts = dotted.split(".")
        for end in range(1, len(parts)):
            symbol = Symbol(".".join(parts[end:]), frozenset({".".join(parts[:end])}))
            if self.catalog.is_type(symbol):
                return symbol
        return Symbol(parts[-1], frozenset({".".join(parts[:-1])}))

    def simple_type(self, name: str) -> Symbol | None:
        """
        The type a simple name names where the file does not declare it: a
        single-type import, a class of the file's own package (a file
        `<name>.java` next to this one), or a type of an on-demand import
        or `java.lang` that a catalog declares. None if it names no catalog
        type.
        """
        if name not in self._types:
            self._types[name] = self._simple_type(name)
        return self._types[name]

    def _simple_type(self, name: str) -> Symbol | None:
        if name in self.single_type:
            return self.resolve_dotted(self.single_type[name])
        if self.same_package(name):
            return Symbol(name, frozenset({self.package}))
        found = [
            symbol
            for prefix in (*self.on_demand, JAVA_LANG)
            if self.catalog.is_type(symbol := self.resolve_dotted(f"{prefix}.{name}"))
        ]
        if not found:
            return None
        # Code that compiles cannot name a type two on-demand imports
        # declare, so the union is exact.
        modules = frozenset(m for symbol in found for m in symbol.modules)
        return Symbol(found[0].name, modules)

    def same_package(self, name: str) -> bool:
        """
        Whether the file's directory has a file for the type `name`, named
        with the same case: a file system that ignores case also opens
        `Android.java` for `android.java`.
        """
        path = self.path.parent / f"{name}.java"
        if path not in self.siblings:
            try:
                digest = hashlib.sha256(path.read_bytes()).hexdigest()
                exact = path.name in os.listdir(path.parent)
            except OSError:
                digest, exact = None, False
            self.siblings[path] = digest if exact else None
        self.dependencies[path] = self.siblings[path]
        return self.siblings[path] is not None

    def static_member(self, name: str) -> Symbol | None:
        """
        The catalog member a static import makes available as `name`:
        single static imports first, then static on-demand imports.
        """
        for owner, member in self.static_single.get(name, []):
            found = find_member(
                self.catalog, self.resolve_dotted(owner), member, SEPARATOR
            )
            if found is not None:
                return found
        for owner in self.static_on_demand:
            found = find_member(
                self.catalog, self.resolve_dotted(owner), name, SEPARATOR
            )
            if found is not None:
                return found
        return None

    def imports_statically(self, name: str) -> bool:
        """Whether a single static import names `name`."""
        return name in self.static_single


def _dotted_child(data: bytes, node: tree_sitter.Node) -> str | None:
    """The dotted name in a package or import declaration."""
    for child in node.named_children:
        if child.type in ("scoped_identifier", "identifier"):
            return SPACE.sub("", node_text(data, child))
    return None
