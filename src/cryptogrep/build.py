from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from loguru import logger

from .catalog import ModuleEntry, dump_catalog
from .plugin import LanguagePlugin
from .scanner import Scanner


@dataclass(frozen=True)
class BuildResult:
    """A catalog in JSON, and the files and directories that could not be read."""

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
) -> BuildResult:
    """
    Builds a catalog of the symbols of the library source under `root`.
    `prefix` is joined to every module name with a slash, e.g. a Go module
    path. Paths matching the plugin's `library_excludes` or `excludes` are
    skipped. Files that cannot be read are logged, skipped and listed in the
    result.
    """
    symbols: dict[str, set[str]] = defaultdict(set)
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
            symbols[join_module(prefix, definition.module)].add(definition.name)
    modules = {
        module: ModuleEntry(symbols=sorted(names)) for module, names in symbols.items()
    }
    return BuildResult(dump_catalog(library, modules), unreadable)
