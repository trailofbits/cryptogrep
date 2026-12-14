"""
The names a Kotlin file imports: explicit imports (with aliases) and star
imports, resolved against the catalog. Declarations of the file itself
are the walker's: local and nested ones win over imports, and top-level
ones lose to explicit imports only.
"""

from __future__ import annotations

import re

import tree_sitter

from ...catalog import Catalog
from ...model import Symbol
from ...scopes import find_member
from ...treesitter import matches, node_text

# Between a type and its members, and between nested types.
SEPARATOR = "."
SPACE = re.compile(r"\s+")


class Names:
    """
    The package and imports of one Kotlin file. Kotlin looks a simple name
    up in the explicit imports first, then in the star imports; a name
    imported with an alias is known only by the alias.
    """

    def __init__(
        self,
        data: bytes,
        root: tree_sitter.Node,
        query: tree_sitter.Query,
        catalog: Catalog,
    ) -> None:
        self.catalog = catalog
        self.package = ""
        # Simple name or alias -> the dotted name an explicit import names.
        self.explicit: dict[str, str] = {}
        # Dotted names imported with an alias, which star imports do not
        # make visible by their own name.
        self.aliased: set[str] = set()
        # Packages, or types for their members, imported with `.*`.
        self.star: list[str] = []
        self._found: dict[str, Symbol | None] = {}
        for captures in matches(query, root):
            for node in captures.get("package", []):
                name = _dotted(data, node)
                if name is not None:
                    self.package = name
            for node in captures.get("import", []):
                self._import(data, node)

    def _import(self, data: bytes, node: tree_sitter.Node) -> None:
        name = _dotted(data, node)
        if name is None:
            return
        children = node.named_children
        if any(child.type == "wildcard_import" for child in children):
            self.star.append(name)
            return
        alias = next((c for c in children if c.type == "import_alias"), None)
        if alias is not None:
            label = next(iter(alias.named_children), None)
            if label is None:
                return
            self.explicit[node_text(data, label)] = name
            self.aliased.add(name)
        else:
            self.explicit[name.rpartition(".")[2]] = name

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

    def target(self, dotted: str) -> Symbol | None:
        """
        The catalog symbol a fully qualified name names: a type, a member
        of a type (a Java static member), or a declaration of a package.
        """
        symbol = self.resolve_dotted(dotted)
        if self.catalog.is_type(symbol):
            return symbol
        owner, _, member = dotted.rpartition(".")
        if not owner:
            return None
        owner_type = self.resolve_dotted(owner)
        if self.catalog.is_type(owner_type):
            found = find_member(self.catalog, owner_type, member, SEPARATOR)
            if found is not None:
                return found
        declared = Symbol(member, frozenset({owner}))
        return declared if self.catalog.declares(declared) else None

    def lookup(self, name: str) -> Symbol | None:
        """
        The catalog symbol the imports make visible as `name`: an explicit
        import (also of a name no catalog has, which hides the rest), else
        a declaration of the file's package, else what the star imports
        name. Code that compiles
        cannot name something two star imports declare, so the union of
        their modules is exact.
        """
        if name not in self._found:
            self._found[name] = self._lookup(name)
        return self._found[name]

    def _lookup(self, name: str) -> Symbol | None:
        if name in self.explicit:
            return self.target(self.explicit[name])
        if self.package:
            own = self.target(f"{self.package}.{name}")
            if own is not None:
                return own
        found = [
            symbol
            for prefix in self.star
            if f"{prefix}.{name}" not in self.aliased
            and (symbol := self.target(f"{prefix}.{name}")) is not None
        ]
        if not found:
            return None
        if any(f.name != found[0].name for f in found):
            return None
        modules = frozenset(m for symbol in found for m in symbol.modules)
        return Symbol(found[0].name, modules)

    def imports(self, name: str) -> bool:
        """Whether an explicit import names `name`, a catalog's or not."""
        return name in self.explicit


def _dotted(data: bytes, node: tree_sitter.Node) -> str | None:
    """The dotted name in a package header or an import."""
    for child in node.named_children:
        if child.type == "identifier":
            return SPACE.sub("", node_text(data, child))
    return None
