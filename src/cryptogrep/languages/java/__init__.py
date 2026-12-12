from __future__ import annotations

from pathlib import Path

from ...catalog import Catalog
from ...model import FileScan, SourceFile
from ...plugin import LanguagePlugin
from .names import Names
from .walker import Walker


class Plugin(LanguagePlugin):
    def __init__(self) -> None:
        super().__init__()
        # Whether each sibling file looked at in this scan exists, with its
        # digest: files of one package share their directory.
        self._siblings: dict[Path, str | None] = {}

    def start_scan(self) -> None:
        self._siblings.clear()

    def scan_file(self, file: SourceFile, catalog: Catalog) -> FileScan:
        # Any Java file can name a catalog type by its fully qualified name,
        # without an import, so every file is walked.
        data, tree, _ = self.parse(file.path)
        root = tree.root_node
        names = Names(
            file.path, data, root, self.queries["java"], catalog, self._siblings
        )
        walker = Walker(file, data, catalog, names)
        walker.program(root)
        return FileScan(
            walker.sites, {**names.dependencies, file.path: self.digest(data)}
        )
