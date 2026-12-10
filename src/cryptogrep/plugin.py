from __future__ import annotations

import hashlib
import inspect
import tomllib
from abc import ABC, abstractmethod
from pathlib import Path

import tree_sitter

from . import __version__
from .model import FileScan
from .treesitter import Grammar


class LanguagePlugin(ABC):
    """
    Base class for language plugins. A plugin is a package under
    `cryptogrep/languages/` that contains:

      - `language.toml` with `name`, `grammar` (a tree-sitter-language-pack
        name) and `extensions`
      - `queries.scm` with the tree-sitter queries the plugin runs
      - `__init__.py` defining `Plugin`, a subclass of this class
    """

    def __init__(self) -> None:
        source = Path(inspect.getfile(type(self)))
        directory = source.parent
        config_bytes = (directory / "language.toml").read_bytes()
        config = tomllib.loads(config_bytes.decode("utf-8"))
        query_source = (directory / "queries.scm").read_text(encoding="utf-8")
        self.name: str = config["name"]
        self.extensions: frozenset[str] = frozenset(config["extensions"])
        self.grammar = Grammar(config["grammar"])
        self.query = self.grammar.query(query_source)

        # Changes whenever the plugin's code, queries or configuration change.
        digest = hashlib.sha256(__version__.encode())
        digest.update(config_bytes)
        digest.update(query_source.encode("utf-8"))
        digest.update(source.read_bytes())
        self.fingerprint = digest.hexdigest()

    def parse(self, path: Path) -> tuple[bytes, tree_sitter.Tree]:
        data = path.read_bytes()
        return data, self.grammar.parse(data)

    @abstractmethod
    def scan_file(self, path: Path) -> FileScan:
        """
        Returns the usage sites in the file at `path`. Locations use `path`
        exactly as given: the scanner owns path normalisation.
        """
