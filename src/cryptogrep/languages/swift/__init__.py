from __future__ import annotations

from pathlib import Path

from ...catalog import Catalog
from ...model import Definition, FileScan, SourceFile
from ...plugin import LanguagePlugin
from .definitions import (
    GraphType,
    SymbolGraph,
    graph_types,
    read_graph,
)
from .names import Names
from .walker import Walker


class Plugin(LanguagePlugin):
    def __init__(self) -> None:
        super().__init__()
        # The types of every symbol graph under a library's root, by USR.
        self._types: dict[Path, dict[str, GraphType]] = {}

    def scan_file(self, file: SourceFile, catalog: Catalog) -> FileScan:
        # A file without imports sees only the standard library, which no
        # catalog describes.
        data, tree, _ = self.parse(file.path)
        root = tree.root_node
        names = Names(data, root, self.queries["swift"])
        digests = {file.path: self.digest(data)}
        if not names.modules:
            return FileScan([], digests)
        walker = Walker(file, data, catalog, names)
        walker.program(root)
        return FileScan(walker.sites, digests)

    def definitions(
        self, path: Path, root: Path, grammar: str | None = None
    ) -> list[Definition]:
        """What the symbol graph at `path` declares (see `SymbolGraph`)."""
        return SymbolGraph(path, self.library_types(root)).definitions()

    def library_types(self, root: Path) -> dict[str, GraphType]:
        """
        The types that the symbol graphs under `root` declare, so that a
        graph's references to another module of the library resolve.
        """
        if root not in self._types:
            types: dict[str, GraphType] = {}
            for path in sorted(root.rglob("*.symbols.json")):
                try:
                    types.update(graph_types(read_graph(path)))
                except OSError:
                    continue  # building reports the file when it reads it
            self._types[root] = types
        return self._types[root]
