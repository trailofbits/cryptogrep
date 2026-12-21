from __future__ import annotations

from pathlib import Path

from ...catalog import Catalog
from ...model import Definition, FileScan, SourceFile
from ...plugin import LanguagePlugin
from .definitions import Definitions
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

    def definitions(
        self, path: Path, root: Path, grammar: str | None = None
    ) -> list[Definition]:
        """What the file at `path` exports (see `Definitions`)."""
        data, tree, _ = self.parse(path, grammar)
        return Definitions(path, root, data, tree.root_node).definitions()

    def module_files(self, root: Path, module: str) -> list[Path]:
        """The `.java` files of package `module` under `root`."""
        directory = root.joinpath(*module.split("."))
        return sorted(
            path for path in directory.glob("*.java") if path.name.endswith(".java")
        )
