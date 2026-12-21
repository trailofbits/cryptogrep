from __future__ import annotations

from pathlib import Path

from cryptogrep.traversal import matching_files

from ...catalog import Catalog
from ...model import Definition, FileScan, SourceFile
from ...plugin import LanguagePlugin
from .definitions import (
    GraphType,
    SymbolGraph,
    extended_modules,
    graph_types,
    read_graph,
)
from .names import Names
from .walker import Walker


class Plugin(LanguagePlugin):
    def __init__(self) -> None:
        super().__init__()
        # The types of every symbol graph under a library's root, by USR.
        self._types: dict[Path, tuple[dict[str, GraphType], frozenset[str]]] = {}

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
        types, extended = self.library_types(root)
        return SymbolGraph(path, types, extended).definitions()

    def library_types(self, root: Path) -> tuple[dict[str, GraphType], frozenset[str]]:
        """
        The types that the symbol graphs under `root` declare, so that a
        graph's references to another module of the library resolve, and
        the modules whose types the library extends.
        """
        if root not in self._types:
            types: dict[str, GraphType] = {}
            extended: set[str] = set()
            for path in sorted(matching_files(root, "*.symbols.json")):
                if not path.name.endswith(".symbols.json"):
                    continue
                try:
                    data = read_graph(path)
                except OSError:
                    continue  # building reports the file when it reads it
                types.update(graph_types(data))
                extended |= extended_modules(path, data)
            self._types[root] = types, frozenset(extended)
        return self._types[root]
