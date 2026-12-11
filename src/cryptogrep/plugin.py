from __future__ import annotations

import hashlib
import inspect
import tomllib
from abc import ABC, abstractmethod
from importlib.metadata import version
from pathlib import Path

import tree_sitter

from . import __version__
from .catalog import Catalog
from .model import Definition, FileScan, SourceFile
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


class LanguagePlugin(ABC):
    """
    Base class for language plugins. A plugin is a package under
    `cryptogrep/languages/` that contains:

      - `language.toml` with `name` (the package name), `grammar` (a
        tree-sitter-language-pack name), `extensions` and optionally
        `library_excludes`, exclude patterns for paths in a library's
        source that are not part of its API (used to build catalogs)
      - `queries.scm` with the tree-sitter queries the plugin runs
      - `__init__.py` defining `Plugin`, a subclass of this class
    """

    def __init__(self) -> None:
        directory = Path(inspect.getfile(type(self))).parent
        config = tomllib.loads((directory / "language.toml").read_text("utf-8"))
        query_source = (directory / "queries.scm").read_text(encoding="utf-8")
        if config["name"] != directory.name:
            raise ValueError(
                f"'{directory / 'language.toml'}': name {config['name']!r} does not "
                f"match the plugin package name {directory.name!r}"
            )
        self.name: str = config["name"]
        self.extensions: frozenset[str] = frozenset(config["extensions"])
        self.library_excludes: tuple[str, ...] = tuple(
            config.get("library_excludes", ())
        )
        self.grammar = Grammar(config["grammar"])
        self.query = self.grammar.query(query_source)
        self.fingerprint = fingerprint(directory)

    def parse(self, path: Path) -> tuple[bytes, tree_sitter.Tree]:
        data = path.read_bytes()
        return data, self.grammar.parse(data)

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
        (`declares`, `is_type`, `bases`, `returns`, `field_type`), and the
        scanner keys its cache on `catalog.fingerprint`.
        """

    def definitions(self, path: Path, root: Path) -> list[Definition]:
        """
        Returns the exported functions defined in the file at `path`, which is
        part of a library rooted at `root`. Used to build catalogs.
        """
        raise NotImplementedError(f"{self.name} does not support building catalogs")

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
        directory / "queries.scm",
    ]
    for path in plugin_files:
        add(f"plugin/{path.relative_to(directory).as_posix()}", path.read_bytes())
    return digest.hexdigest()
