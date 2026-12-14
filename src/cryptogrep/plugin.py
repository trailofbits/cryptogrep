from __future__ import annotations

import hashlib
import inspect
import tomllib
from abc import ABC, abstractmethod
from collections.abc import Mapping
from importlib.metadata import version
from pathlib import Path
from typing import NamedTuple

import tree_sitter

from . import __version__
from .catalog import Catalog
from .model import Definition, FileScan, SourceFile, TypeRef
from .treesitter import Grammar

# The core modules whose code shapes usage sites or the way the cache stores
# them, including the catalog's type queries, and the distributions that
# provide the parser and the grammars.
CORE_DIRECTORY = Path(__file__).parent
CORE_MODULES = (
    "model.py",
    "treesitter.py",
    "plugin.py",
    "cache.py",
    "catalog.py",
    "scopes.py",
)
GRAMMAR_DISTRIBUTIONS = ("tree-sitter", "tree-sitter-language-pack")


class Parsed(NamedTuple):
    """A parsed file: its contents, syntax tree and the grammar used."""

    data: bytes
    tree: tree_sitter.Tree
    grammar: str


class LanguagePlugin(ABC):
    """
    Base class for language plugins. A plugin is a package under
    `cryptogrep/languages/` that contains:

      - `language.toml` with `name` (the package name), `[grammars]`, which
        maps each tree-sitter-language-pack grammar the plugin uses to the
        file extensions it parses (the first grammar also parses files
        with other extensions), optionally `separator` (between a type and
        its members in catalog names, `.` by default), `library_excludes`, exclude
        patterns for paths in a library's source that are not part of its
        API (used to build catalogs), `build_files`, patterns for the
        names of files that describe a library's API, which `build` reads
        with `definitions` and scans never read (e.g. `*.symbols.json`),
        and `catalogs`, the catalog directories the plugin reads, in order
        (its own name by default; a plugin without `definitions` reads
        another language's catalogs and cannot build them)
      - `queries/<grammar>.scm` with the tree-sitter queries the plugin
        runs on files of each grammar
      - `__init__.py` defining `Plugin`, a subclass of this class
    """

    def __init__(self) -> None:
        directory = Path(inspect.getfile(type(self))).parent
        config_path = directory / "language.toml"
        config = tomllib.loads(config_path.read_text("utf-8"))
        if config["name"] != directory.name:
            raise ValueError(
                f"'{config_path}': name {config['name']!r} does not "
                f"match the plugin package name {directory.name!r}"
            )
        self.name: str = config["name"]
        self.separator: str = config.get("separator", ".")
        self.grammars: dict[str, Grammar] = {}
        self.queries: dict[str, tree_sitter.Query] = {}
        self._by_extension: dict[str, str] = {}
        for name, extensions in config["grammars"].items():
            for extension in extensions:
                if extension in self._by_extension:
                    raise ValueError(
                        f"'{config_path}': extension '{extension}' is listed for "
                        "more than one grammar"
                    )
                self._by_extension[extension] = name
            grammar = self.grammars[name] = Grammar(name)
            source = (directory / "queries" / f"{name}.scm").read_text("utf-8")
            self.queries[name] = grammar.query(source)
        self.extensions: frozenset[str] = frozenset(self._by_extension)
        self.library_excludes: tuple[str, ...] = tuple(
            config.get("library_excludes", ())
        )
        self.build_files: tuple[str, ...] = tuple(config.get("build_files", ()))
        catalogs = config.get("catalogs", [self.name])
        if not (
            isinstance(catalogs, list)
            and catalogs
            and all(isinstance(c, str) and c for c in catalogs)
        ):
            raise ValueError(
                f"'{config_path}': catalogs must be a non-empty list of names"
            )
        self.catalogs: tuple[str, ...] = tuple(catalogs)
        self.fingerprint = fingerprint(directory)

    def grammar_of(self, path: Path) -> str:
        """
        The grammar that parses `path`: the one that lists its extension, or
        the first grammar.
        """
        extension = path.suffix.removeprefix(".")
        return self._by_extension.get(extension, next(iter(self.grammars)))

    def parse(self, path: Path, grammar: str | None = None) -> Parsed:
        """Parses `path` with `grammar`, or the grammar that `grammar_of` chooses."""
        grammar = grammar or self.grammar_of(path)
        data = path.read_bytes()
        return Parsed(data, self.grammars[grammar].parse(data), grammar)

    @staticmethod
    def digest(data: bytes) -> str:
        """Returns the digest of file contents recorded in `FileScan`."""
        return hashlib.sha256(data).hexdigest()

    def start_scan(self) -> None:
        """
        Called by the scanner at the start of each scan. A plugin that keeps
        state between the files of a scan, e.g. what it read from shared
        headers, clears it here, since files may change between scans.
        Most plugins keep no such state.
        """
        return

    @abstractmethod
    def scan_file(self, file: SourceFile, catalog: Catalog) -> FileScan:
        """
        Returns the usage sites in `file`, and the digest of every file read
        to find them, `file.path` included. Plugins read `file.path` and
        pass `file` to `Location.from_node`; they never rewrite the path
        (the scanner owns path normalisation). `catalog` is the language's
        catalog; plugins only call its type information queries
        (`declares`, `is_type`, `bases`, `returns`, `field_type`,
        `parameters`, `parameter_type`, `value`, `varargs`), and the
        scanner keys its cache on `catalog.fingerprint`.
        """

    def definitions(
        self, path: Path, root: Path, grammar: str | None = None
    ) -> list[Definition]:
        """
        Returns what the file at `path`, which is part of a library rooted at
        `root`, exports. Used to build catalogs. `grammar` overrides the
        grammar `grammar_of` chooses.
        """
        raise NotImplementedError(f"{self.name} does not support building catalogs")

    def reexports(
        self, path: Path, root: Path, grammar: str | None = None
    ) -> tuple[str, list[str]] | None:
        """
        Returns the module the file at `path` (part of a library rooted at
        `root`) defines and the modules whose symbols it makes visible to
        code that imports it, e.g. a C header's includes; None if the
        language has no such re-exports.
        """
        return None

    def resolve_type(
        self, name: str, owner: str, types: Mapping[str, str]
    ) -> TypeRef | None:
        """
        Resolves a type that a definition named `owner` refers to by `name`
        alone (with an empty module), given the module of each of the
        library's types by name. Returns None if `name` is not one of them.
        Plugins of languages that refer to types by name, not by module,
        implement this.
        """
        return None

    def module_files(self, root: Path, module: str) -> list[Path]:
        """
        Returns the files under `root` that define `module`, for reading
        type information from sources outside the library being built.
        """
        raise NotImplementedError(f"{self.name} does not support type sources")


def fingerprint(directory: Path) -> str:
    """
    Returns a digest of everything that determines the usage sites produced
    by the plugin package in `directory`: its Python modules, configuration
    and queries, the core modules that build sites, and the versions of
    tree-sitter and the grammars.
    """
    digest = hashlib.sha256()

    def add(label: str, data: bytes) -> None:
        for part in (label.encode("utf-8"), data):
            digest.update(len(part).to_bytes(8, "big"))
            digest.update(part)

    add("cryptogrep", __version__.encode("utf-8"))
    for distribution in GRAMMAR_DISTRIBUTIONS:
        add(distribution, version(distribution).encode("utf-8"))
    for name in CORE_MODULES:
        add(f"core/{name}", (CORE_DIRECTORY / name).read_bytes())
    plugin_files = [
        *sorted(directory.rglob("*.py")),
        directory / "language.toml",
        *sorted(directory.rglob("*.scm")),
    ]
    for path in plugin_files:
        add(f"plugin/{path.relative_to(directory).as_posix()}", path.read_bytes())
    return digest.hexdigest()
