from __future__ import annotations

from pathlib import Path

from ...catalog import Catalog
from ...model import Definition, FileScan, SourceFile
from ...plugin import LanguagePlugin
from ...treesitter import matches
from .definitions import Definitions, module_name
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

    def definitions(
        self, path: Path, root: Path, grammar: str | None = None
    ) -> list[Definition]:
        """
        What the module of the file at `path` defines and re-exports (see
        `Definitions`). The module is the file's dotted path relative to
        `root`; a source file with a stub next to it defines nothing, as the
        stub describes it.
        """
        if path.suffix != ".pyi" and path.with_suffix(".pyi").is_file():
            return []
        data, tree, _ = self.parse(path, grammar)
        module = module_name(path, root)
        package = module if path.stem == "__init__" else module.rpartition(".")[0]
        definitions = Definitions(data, module, package, self.grammars["python"])
        return definitions.module_definitions(tree.root_node)

    def module_files(self, root: Path, module: str) -> list[Path]:
        """The stub or, without one, the source of `module` under `root`."""
        base = root.joinpath(*module.split("."))
        for path in (
            base.parent / f"{base.name}.pyi",
            base / "__init__.pyi",
            base.parent / f"{base.name}.py",
            base / "__init__.py",
        ):
            if path.is_file():
                return [path]
        return []
