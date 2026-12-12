from __future__ import annotations

from ...catalog import Catalog
from ...model import FileScan, SourceFile
from ...plugin import LanguagePlugin
from .walker import Walker

# TypeScript declaration files describe an API; `build` reads them, and a
# scan does not, since they hold no code that runs.
DECLARATION_SUFFIXES = (".d.ts", ".d.mts", ".d.cts")


class Plugin(LanguagePlugin):
    def scan_file(self, file: SourceFile, catalog: Catalog) -> FileScan:
        if file.path.name.endswith(DECLARATION_SUFFIXES):
            data = file.path.read_bytes()
            return FileScan([], {file.path: self.digest(data)})
        # The global `crypto` needs no import, so every file is walked.
        data, tree, _ = self.parse(file.path)
        walker = Walker(file, data, catalog)
        walker.program(tree.root_node)
        return FileScan(walker.sites, {file.path: self.digest(data)})
