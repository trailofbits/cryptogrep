from __future__ import annotations

from ...catalog import Catalog
from ...model import FileScan, SourceFile
from ...plugin import LanguagePlugin
from .names import Names
from .walker import Walker


class Plugin(LanguagePlugin):
    """
    Kotlin code calls Java libraries by their Java names, so the plugin
    reads the Java catalogs. It has no `definitions`: Kotlin libraries are
    not catalogued.
    """

    def scan_file(self, file: SourceFile, catalog: Catalog) -> FileScan:
        # Any Kotlin file can name a catalog type by its fully qualified
        # name, without an import, so every file is walked.
        data, tree, _ = self.parse(file.path)
        root = tree.root_node
        names = Names(data, root, self.queries["kotlin"], catalog)
        walker = Walker(file, data, catalog, names)
        walker.program(root)
        return FileScan(walker.sites, {file.path: self.digest(data)})
