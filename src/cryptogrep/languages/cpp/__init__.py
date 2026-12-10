from __future__ import annotations

from pathlib import Path
from typing import NamedTuple

from ...model import FileScan, Location, SourceFile, Symbol, UsageSite
from ...plugin import LanguagePlugin
from ...treesitter import Captures, matches, node_text


class Include(NamedTuple):
    name: str
    system: bool


def strip_template_arguments(text: str) -> str:
    """Removes (possibly nested) template arguments: `a::b<c<d>>::e` -> `a::b::e`."""
    result = []
    depth = 0
    for char in text:
        if char == "<":
            depth += 1
        elif char == ">":
            depth = max(depth - 1, 0)
        elif depth == 0:
            result.append(char)
    return "".join(result)


def qualified_name(text: str) -> str:
    """
    Normalizes the name in a qualified call: removes template arguments,
    whitespace and a leading global qualifier. `::ns :: f<T>` -> `ns::f`.
    """
    parts = [part.strip() for part in strip_template_arguments(text).split("::")]
    return "::".join(parts).removeprefix("::")


class Plugin(LanguagePlugin):
    def __init__(self) -> None:
        super().__init__()
        self._direct: dict[Path, list[Include]] = {}
        self._transitive: dict[Path, tuple[frozenset[str], frozenset[Path]]] = {}

    def scan_file(self, file: SourceFile) -> FileScan:
        path = file.path.resolve()
        data, tree = self.parse(file.path)
        captures = matches(self.query, tree.root_node)
        self._direct[path] = self._includes(data, captures)
        modules, headers = self._transitive_includes(path, set())
        sites: list[UsageSite] = []
        # No catalog symbol can match without an include.
        for capture in captures if modules else []:
            if "call.callee" not in capture:
                continue
            callee = capture["call.callee"][0]
            if "call.qualified" in capture:
                name = qualified_name(node_text(data, capture["call.qualified"][0]))
            else:
                name = node_text(data, capture["call.name"][0])
            sites.append(
                UsageSite(
                    target=Symbol(name, modules),
                    text=node_text(data, callee),
                    location=Location.from_node(file, data, callee),
                )
            )
        return FileScan(sites, headers)

    def _includes(self, data: bytes, captures: list[Captures]) -> list[Include]:
        includes = []
        for capture in captures:
            if "import.path" in capture:
                node = capture["import.path"][0]
                name = node_text(data, node).strip('<>"')
                includes.append(Include(name, node.type == "system_lib_string"))
        return includes

    def _transitive_includes(
        self, path: Path, active: set[Path]
    ) -> tuple[frozenset[str], frozenset[Path]]:
        """
        Returns the names of all headers included by `path`, and the local
        header files that were read to find them. Local (`"..."`) includes are
        followed relative to the including file; system (`<...>`) includes are
        not. `active` holds the files on the current include chain and is used
        to break include cycles.
        """
        if path in self._transitive:
            return self._transitive[path]
        if path not in self._direct:
            data, tree = self.parse(path)
            self._direct[path] = self._includes(
                data, matches(self.query, tree.root_node)
            )
        names = {include.name for include in self._direct[path]}
        if path in active:
            return frozenset(names), frozenset()
        active.add(path)
        headers: set[Path] = set()
        for include in self._direct[path]:
            header = (path.parent / include.name).resolve()
            if include.system or not header.is_file():
                continue
            header_names, header_files = self._transitive_includes(header, active)
            names |= header_names
            headers |= header_files | {header}
        active.discard(path)
        self._transitive[path] = (frozenset(names), frozenset(headers))
        return self._transitive[path]
