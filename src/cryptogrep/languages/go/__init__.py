from __future__ import annotations

import re
from collections import defaultdict
from pathlib import Path

from ...model import Definition, FileScan, Location, SourceFile, Symbol, UsageSite
from ...plugin import LanguagePlugin
from ...treesitter import Captures, matches, node_text


def default_package_name(import_path: str) -> str:
    """
    Returns the package name assumed for an import without an explicit
    name, following goimports' `ImportPathToAssumedName`: the last path
    element, or the one before it if the last is a major version (`v2`),
    without a `go-` prefix and cut at the first character that cannot
    appear in an identifier (`yaml.v3` -> `yaml`, `tink-go` -> `tink`).
    """
    parts = import_path.split("/")
    name = parts[-1]
    if re.fullmatch(r"v[0-9]+", name) and len(parts) > 1:
        name = parts[-2]
    name = name.removeprefix("go-")
    for i, char in enumerate(name):
        if not (char == "_" or char.isalpha() or char.isdecimal()):
            return name[:i]
    return name


class Plugin(LanguagePlugin):
    def scan_file(self, file: SourceFile) -> FileScan:
        data, tree = self.parse(file.path)
        captures = matches(self.query, tree.root_node)
        packages, dot_imports = self._imports(data, captures)
        sites: list[UsageSite] = []
        for capture in captures:
            if "use.name" not in capture:
                continue
            name = node_text(data, capture["use.name"][0])
            if "use.receiver" in capture:
                modules = packages.get(node_text(data, capture["use.receiver"][0]))
            elif name[0].isupper():
                # A dot import only brings exported (capitalised) names into
                # scope.
                modules = dot_imports
            else:
                continue
            if not modules:
                continue
            use = capture["use"][0]
            sites.append(
                UsageSite(
                    target=Symbol(name, frozenset(modules)),
                    text=node_text(data, use),
                    location=Location.from_node(file, data, use),
                )
            )
        return FileScan(sites, {file.path: self.digest(data)})

    def definitions(self, path: Path, root: Path) -> list[Definition]:
        """
        Exported functions outside tests. The module is the directory relative
        to `root` (the library's module path is added by `build`), and the
        search text is `package.Name`.
        """
        if path.name.endswith("_test.go"):
            return []
        data, tree = self.parse(path)
        captures = matches(self.query, tree.root_node)
        package = next(
            (node_text(data, c["package"][0]) for c in captures if "package" in c), ""
        )
        relative = path.parent.relative_to(root).as_posix()
        module = "" if relative == "." else relative
        names = [node_text(data, c["def.name"][0]) for c in captures if "def.name" in c]
        return [
            Definition(module, name, f"{package}.{name}")
            for name in names
            if name[0].isupper()
        ]

    def _imports(
        self, data: bytes, captures: list[Captures]
    ) -> tuple[dict[str, set[str]], set[str]]:
        """Returns (package name -> import paths, dot-imported paths)."""
        packages: dict[str, set[str]] = defaultdict(set)
        dot_imports: set[str] = set()
        for capture in captures:
            if "import.path" not in capture:
                continue
            import_path = node_text(data, capture["import.path"][0]).strip('"`')
            if "import.alias" in capture:
                alias = node_text(data, capture["import.alias"][0])
            else:
                alias = default_package_name(import_path)
            if alias == ".":
                dot_imports.add(import_path)
            elif alias != "_":
                packages[alias].add(import_path)
        return packages, dot_imports
