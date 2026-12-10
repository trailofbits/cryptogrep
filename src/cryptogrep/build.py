from __future__ import annotations

import re
import tomllib
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from loguru import logger

from .catalog import ModuleEntry, dump_catalog
from .plugin import LanguagePlugin
from .scanner import Scanner

KEYWORDS = Path(__file__).parent / "data" / "keywords.toml"
GENERIC = "generic/Crypto"


class Classifier:
    """
    Classifies names using the generic keyword lists in `data/keywords.toml`:
    tables of API type -> regular expressions, matched case-insensitively
    anywhere in the name. API types matching `ignore_api_types` are left out.
    """

    def __init__(
        self, path: Path = KEYWORDS, ignore_api_types: str | None = None
    ) -> None:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        ignore = (
            re.compile(ignore_api_types, re.IGNORECASE) if ignore_api_types else None
        )
        self._patterns = {
            api_type: re.compile("|".join(keywords), re.ASCII | re.IGNORECASE)
            for table in data.values()
            for api_type, keywords in table.items()
            if not (ignore and ignore.search(api_type))
        }

    def classify(self, text: str) -> list[str]:
        """Returns matching API types, with `generic/Crypto` only as a fallback."""
        api_types = sorted(t for t, p in self._patterns.items() if p.search(text))
        if len(api_types) > 1 and GENERIC in api_types:
            api_types.remove(GENERIC)
        return api_types


@dataclass(frozen=True)
class BuildResult:
    """A catalog in TOML, and the files and directories that could not be read."""

    catalog: str
    unreadable: list[Path]


def join_module(prefix: str, module: str) -> str:
    """Joins `prefix` and `module` with one slash, or none if either is empty."""
    return "/".join(part for part in (prefix.rstrip("/"), module) if part)


def build_catalog(
    plugin: LanguagePlugin,
    root: Path,
    library: str,
    prefix: str = "",
    excludes: Sequence[str] = (),
    classifier: Classifier | None = None,
) -> BuildResult:
    """
    Builds a catalog for the library source under `root`. Functions that
    match no keyword are classified as `library/<library>`. `prefix` is
    joined to every module name with a slash, e.g. a Go module path. Paths
    matching the plugin's `library_excludes` or `excludes` are skipped.
    Files that cannot be read are logged, skipped and listed in the result.
    """
    classifier = classifier or Classifier()
    symbols: dict[str, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
    unreadable: list[Path] = []

    def on_error(path: Path, error: OSError) -> None:
        logger.warning(f"cannot read '{path}'")
        unreadable.append(path)

    scanner = Scanner(
        [plugin], {}, [*plugin.library_excludes, *excludes], default_plugin=plugin
    )
    for library_root, path, _ in scanner.walk([root], on_error):
        logger.info(f"parsing '{path}'")
        try:
            definitions = plugin.definitions(path, library_root)
        except OSError as e:
            on_error(path, e)
            continue
        for definition in definitions:
            module = join_module(prefix, definition.module)
            api_types = classifier.classify(definition.search_text)
            symbols[module][definition.name] += api_types or [f"library/{library}"]
    modules = {
        module: ModuleEntry(symbols=dict(entries))
        for module, entries in symbols.items()
    }
    return BuildResult(dump_catalog(library, modules), unreadable)
