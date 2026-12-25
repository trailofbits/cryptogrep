from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from ...catalog import Catalog
from ...model import Definition, FileScan, SourceFile, TypeRef
from ...plugin import LanguagePlugin
from .definitions import definitions
from .names import Parts, Resolver, regular_path
from .walker import Walker


class Plugin(LanguagePlugin):
    def scan_file(self, file: SourceFile, catalog: Catalog) -> FileScan:
        data, tree, _ = self.parse(file.path)
        resolver = Resolver(self, file, data, tree.root_node)
        sites = Walker(file, catalog, resolver).walk(tree.root_node)
        return FileScan(sites, resolver.dependencies)

    def definitions(
        self, path: Path, root: Path, grammar: str | None = None
    ) -> list[Definition]:
        """Build from a crate's src directory with the crate as library prefix."""
        relative = path.relative_to(root).with_suffix("")
        crate: Parts = ()
        # A type source can contain several crate checkouts named by import.
        if (
            len(relative.parts) >= 3
            and relative.parts[1] == "src"
            and not (root / "lib.rs").is_file()
        ):
            crate = relative.parts[:1]
            root = root / crate[0] / "src"
            relative = Path(*relative.parts[2:])
        if path.stem == "mod" or relative.parts in {("lib",), ("main",)}:
            relative = relative.parent
        return definitions(self, root, path, crate + relative.parts, crate, grammar)

    def module_files(self, root: Path, module: str) -> list[Path]:
        """Find a Rust module or a crate checkout under a type source root."""
        parts = module.split("/")
        if not all(part.isidentifier() for part in parts):
            return []
        base = root.joinpath(*parts)
        candidates = [base.with_suffix(".rs"), base / "mod.rs"]
        src = root / parts[0] / "src"
        if len(parts) == 1:
            candidates.append(src / "lib.rs")
        else:
            nested = src.joinpath(*parts[1:])
            candidates.extend([nested.with_suffix(".rs"), nested / "mod.rs"])
        for path in candidates:
            if regular_path(root, path) and path.is_file():
                return [path]
        return []

    def resolve_type(self, name: str, owner: str, types: Mapping[str, str]) -> TypeRef:
        # An empty module denotes the crate root. The builder checks the type
        # after adding the crate prefix and resolving re-exports at the root.
        return TypeRef("", name)
