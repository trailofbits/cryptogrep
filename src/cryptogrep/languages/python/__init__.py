from __future__ import annotations

from ...catalog import Catalog
from ...model import FileScan, SourceFile
from ...plugin import LanguagePlugin
from ...treesitter import matches
from .walker import Walker


class Plugin(LanguagePlugin):
    def scan_file(self, file: SourceFile, catalog: Catalog) -> FileScan:
        data, tree, _ = self.parse(file.path)
        digest = self.digest(data)
        # A file that imports nothing cannot name a catalog symbol.
        if not matches(self.queries["python"], tree.root_node):
            return FileScan([], {file.path: digest})
        walker = Walker(file, data, catalog, self.grammars["python"])
        walker.module(tree.root_node)
        return FileScan(walker.sites, {file.path: digest})
