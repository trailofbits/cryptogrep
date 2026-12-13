from __future__ import annotations

from ...catalog import Catalog
from ...model import FileScan, SourceFile
from ...plugin import LanguagePlugin
from .names import Names
from .walker import Walker


class Plugin(LanguagePlugin):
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
