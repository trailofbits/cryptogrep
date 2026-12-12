from __future__ import annotations

from pathlib import Path

from ...catalog import Catalog
from ...model import Definition, FileScan, SourceFile
from ...plugin import LanguagePlugin
from . import definitions
from .definitions import DECLARATION_SUFFIXES, Definitions
from .walker import Walker


class Plugin(LanguagePlugin):
    def scan_file(self, file: SourceFile, catalog: Catalog) -> FileScan:
        if file.path.name.endswith(DECLARATION_SUFFIXES):
            # Declaration files describe an API; `build` reads them, and a
            # scan does not, since they hold no code that runs.
            data = file.path.read_bytes()
            return FileScan([], {file.path: self.digest(data)})
        # The global `crypto` needs no import, so every file is walked.
        data, tree, _ = self.parse(file.path)
        walker = Walker(file, data, catalog)
        walker.program(tree.root_node)
        return FileScan(walker.sites, {file.path: self.digest(data)})

    def definitions(
        self, path: Path, root: Path, grammar: str | None = None
    ) -> list[Definition]:
        """
        What the TypeScript declaration file at `path` declares (see
        `Definitions`); other files of a package are not read.
        """
        if not path.name.endswith(DECLARATION_SUFFIXES):
            return []
        data, tree, _ = self.parse(path, grammar or "typescript")
        return Definitions(path, root, data, tree.root_node).definitions()

    def module_files(self, root: Path, module: str) -> list[Path]:
        """The declaration files under `root` that declare `module`."""
        return definitions.module_files(root, module)
