from __future__ import annotations

from pathlib import Path
from typing import NamedTuple

import tree_sitter
from loguru import logger

from ...catalog import Catalog
from ...model import Definition, FileScan, Location, SourceFile, Symbol, UsageSite
from ...plugin import LanguagePlugin
from ...treesitter import Captures, matches, node_text


class Include(NamedTuple):
    name: str
    system: bool


def qualified_name(data: bytes, node: tree_sitter.Node) -> str:
    """
    Returns the name in a `qualified_identifier` without template arguments,
    whitespace or a leading global qualifier: `::ns :: f<T>` -> `ns::f`.
    """
    parts: list[str] = []
    current: tree_sitter.Node | None = node
    while current is not None and current.type == "qualified_identifier":
        scope = current.child_by_field_name("scope")
        if scope is not None:
            parts.append(_name(data, scope))
        current = current.child_by_field_name("name")
    if current is not None:
        parts.append(_name(data, current))
    return "::".join(parts)


def _name(data: bytes, node: tree_sitter.Node) -> str:
    """Returns one component of a qualified name."""
    if node.type in ("template_type", "template_function"):
        name = node.child_by_field_name("name")
        return _name(data, name) if name is not None else node_text(data, node)
    if node.type == "dependent_name":
        # `template make<int>` in `ns::template make<int>`.
        return _name(data, node.named_children[0])
    if node.type == "operator_name":
        # `operator <<` -> `operator<<`, but `operator new` keeps its space.
        _, *rest = (node_text(data, child) for child in node.children)
        symbol = "".join(rest)
        return "operator" + (" " if symbol[:1].isalnum() else "") + symbol
    return "".join(node_text(data, node).split())


def header_module(path: Path, root: Path) -> str:
    """
    Guesses the include path for a header: the part after an `include`
    directory if there is one, and otherwise the path relative to `root`.
    """
    parts = path.relative_to(root).parts
    if "include" in parts[:-1]:
        parts = parts[parts.index("include") + 1 :]
    return Path(*parts).as_posix()


class Plugin(LanguagePlugin):
    def __init__(self) -> None:
        super().__init__()
        # The digest and direct includes of each file read so far in this
        # scan (None if it could not be read). They depend only on the
        # file's contents, so they can be shared between scanned files.
        self._direct: dict[Path, tuple[str, list[Include]] | None] = {}

    def start_scan(self) -> None:
        self._direct.clear()

    def scan_file(self, file: SourceFile, catalog: Catalog) -> FileScan:
        path = file.path.resolve()
        data, tree, grammar = self.parse(file.path)
        captures = matches(self.queries[grammar], tree.root_node)
        includes = self._includes(data, captures)
        digest = self.digest(data)
        self._direct[path] = digest, includes
        modules, headers = self._transitive_includes(path, includes)
        sites: list[UsageSite] = []
        # No catalog symbol can match without an include.
        for capture in captures if modules else []:
            if "call.callee" not in capture:
                continue
            callee = capture["call.callee"][0]
            if "call.qualified" in capture:
                name = qualified_name(data, capture["call.qualified"][0])
            else:
                name = node_text(data, capture["call.name"][0])
            sites.append(
                UsageSite(
                    target=Symbol(name, modules),
                    text=node_text(data, callee),
                    location=Location.from_node(file, data, callee),
                )
            )
        return FileScan(sites, {file.path: digest, **headers})

    def definitions(self, path: Path, root: Path) -> list[Definition]:
        """Functions declared or defined in header files."""
        if not path.suffix.lower().startswith(".h"):
            return []
        data, tree, grammar = self.parse(path)
        module = header_module(path, root)
        return [
            Definition(module, name)
            for capture in matches(self.queries[grammar], tree.root_node)
            if "def.name" in capture
            for name in [node_text(data, capture["def.name"][0])]
        ]

    def module_files(self, root: Path, module: str) -> list[Path]:
        """The header `module` (e.g. `openssl/evp.h`) under `root`, if it exists."""
        path = root / module
        return [path] if path.is_file() else []

    def _includes(self, data: bytes, captures: list[Captures]) -> list[Include]:
        includes: list[Include] = []
        for capture in captures:
            if "import.path" in capture:
                node = capture["import.path"][0]
                name = node_text(data, node).strip('<>"')
                includes.append(Include(name, node.type == "system_lib_string"))
        return includes

    def _header_includes(self, header: Path) -> tuple[str, list[Include]] | None:
        """
        Returns the digest and direct includes of `header`, or None if it
        cannot be read.
        """
        if header not in self._direct:
            try:
                data, tree, grammar = self.parse(header)
            except OSError:
                logger.warning(f"cannot read '{header}'")
                self._direct[header] = None
            else:
                query = self.queries[grammar]
                includes = self._includes(data, matches(query, tree.root_node))
                self._direct[header] = self.digest(data), includes
        return self._direct[header]

    def _transitive_includes(
        self, path: Path, includes: list[Include]
    ) -> tuple[frozenset[str], dict[Path, str | None]]:
        """
        Returns the names of all headers included by `path`, whose direct
        includes are `includes`, and the local header paths the result
        depends on: the headers that were read, with the digests of the
        contents that were used, and the paths looked up for unresolved
        local includes, with None. Local (`"..."`) includes are followed
        relative to the including file; system (`<...>`) includes are not. A
        local header that does not exist or cannot be read is unresolved: its
        name is kept, but it is not followed. Each header is visited once,
        which breaks include cycles.
        """
        names: set[str] = set()
        headers: dict[Path, str | None] = {}
        pending = [(path.parent, includes)]
        while pending:
            directory, current = pending.pop()
            for include in current:
                names.add(include.name)
                if include.system:
                    continue
                header = (directory / include.name).resolve()
                if header == path or header in headers:
                    continue
                read = self._header_includes(header) if header.is_file() else None
                if read is None:
                    headers[header] = None
                    continue
                headers[header], header_includes = read
                pending.append((header.parent, header_includes))
        return frozenset(names), headers
