from __future__ import annotations

import re
from collections import defaultdict
from pathlib import Path

from ...model import FileScan, Location, Span, Symbol, UsageSite
from ...plugin import LanguagePlugin
from ...treesitter import Captures, matches, node_text


def default_package_name(import_path: str) -> str:
    """
    Guesses the package name for an import without an explicit alias: the
    last path element, skipping a major version suffix (`.../v2`) and
    dropping a gopkg.in version (`yaml.v3`).
    """
    parts = import_path.split("/")
    name = parts[-1]
    if re.fullmatch(r"v[0-9]+", name) and len(parts) > 1:
        name = parts[-2]
    return re.sub(r"\.v[0-9]+$", "", name)


class Plugin(LanguagePlugin):
    def scan_file(self, path: Path) -> FileScan:
        path = path.resolve()
        data, tree = self.parse(path)
        captures = matches(self.query, tree.root_node)
        packages, dot_imports = self._imports(data, captures)
        sites = []
        for capture in captures:
            if "call.name" not in capture:
                continue
            if "call.receiver" in capture:
                modules = packages.get(node_text(data, capture["call.receiver"][0]))
            else:
                modules = dot_imports
            if not modules:
                continue
            callee = capture["call.callee"][0]
            sites.append(
                UsageSite(
                    target=Symbol(
                        node_text(data, capture["call.name"][0]), frozenset(modules)
                    ),
                    text=node_text(data, callee),
                    location=Location(path, Span.from_node(data, callee)),
                )
            )
        return FileScan(sites)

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
