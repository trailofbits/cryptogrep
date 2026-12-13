"""
The modules a Swift file imports. A name that the file does not bind is
looked up in every imported module: Swift requires such a name to be
unambiguous, so the union of the imported modules is exact for code that
compiles.
"""

from __future__ import annotations

import tree_sitter

from ...model import Symbol
from ...treesitter import matches, node_text


class Names:
    """The modules that the file's imports make visible."""

    def __init__(
        self, data: bytes, root: tree_sitter.Node, query: tree_sitter.Query
    ) -> None:
        modules: set[str] = set()
        for captures in matches(query, root):
            for node in captures.get("import", []):
                module = _module(data, node)
                if module is not None:
                    modules.add(module)
        self.modules = frozenset(modules)

    def symbol(self, name: str) -> Symbol:
        """`name` as the imported modules may export it."""
        return Symbol(name, self.modules)


def _module(data: bytes, node: tree_sitter.Node) -> str | None:
    """
    The module an import makes visible: `CommonCrypto` for `import
    CommonCrypto.CommonDigest` (a submodule) and for `import func
    CommonCrypto.CC_SHA256` (one declaration), since code that compiles
    names only what it sees.
    """
    path = next((c for c in node.named_children if c.type == "identifier"), None)
    if path is None:
        return None
    first = next(
        (c for c in path.named_children if c.type == "simple_identifier"), None
    )
    return None if first is None else node_text(data, first)
