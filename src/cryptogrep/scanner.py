from __future__ import annotations

import logging
import os
import re
from collections.abc import Iterator, Sequence
from pathlib import Path

from .catalog import Catalog
from .languages import available_languages, load_plugin
from .model import Finding
from .plugin import LanguagePlugin

logger = logging.getLogger(__name__)

BUILTIN_CATALOGS = Path(__file__).parent / "catalogs"


class Scanner:
    def __init__(
        self,
        plugins: Sequence[LanguagePlugin],
        catalogs: dict[str, Catalog],
        ignore_files: str | None = None,
    ):
        self._plugins = list(plugins)
        self._catalogs = catalogs
        self._ignore_files = ignore_files
        self._by_extension = {
            extension: plugin
            for plugin in self._plugins
            for extension in plugin.extensions
        }

    def walk(
        self, roots: Sequence[Path]
    ) -> Iterator[tuple[Path, Path, LanguagePlugin]]:
        """
        Yields `(root, path, plugin)` for each file to scan. A root that is a
        file is always scanned; if its extension is unknown and only one
        language is enabled, that language is used.

        Paths are absolute and normalised but not symlink-resolved, so each
        path stays under its root. A file reached through several paths is
        yielded once, under the first.
        """
        seen: set[Path] = set()
        for root in roots:
            root = _normalise(root)
            if root.is_file():
                plugin = self._plugin_for(root)
                if plugin is None and len(self._plugins) == 1:
                    plugin = self._plugins[0]
                if plugin is None:
                    logger.warning("skipping %s: unknown file type", root)
                    continue
                candidates = [(root.parent, root, plugin)]
            elif root.is_dir():
                candidates = []
                for path in sorted(root.rglob("*")):
                    plugin = self._plugin_for(path)
                    if plugin is None or not path.is_file():
                        continue
                    if self._ignore_files and path.match(self._ignore_files):
                        logger.debug("ignoring %s", path)
                        continue
                    candidates.append((root, path, plugin))
            else:
                raise FileNotFoundError(f"{root} does not exist")
            for root_dir, path, plugin in candidates:
                key = path.resolve()
                if key not in seen:
                    seen.add(key)
                    yield root_dir, path, plugin

    def scan(self, roots: Sequence[Path]) -> list[Finding]:
        findings = []
        for root, path, plugin in self.walk(roots):
            logger.info("scanning %s", path)
            try:
                result = plugin.scan_file(path)
            except OSError as e:
                logger.warning("failed to read %s: %s", path, e)
                continue
            catalog = self._catalogs[plugin.name]
            for site in result.sites:
                for hit in catalog.lookup(site):
                    findings.append(
                        Finding(
                            location=site.location,
                            root=root,
                            text=site.text,
                            library=hit.library,
                            module=hit.module,
                            api_type=hit.api_type,
                        )
                    )
        return sorted(findings, key=Finding.sort_key)

    def _plugin_for(self, path: Path) -> LanguagePlugin | None:
        return self._by_extension.get(path.suffix.removeprefix("."))


def _normalise(path: Path) -> Path:
    # Not `resolve()`: following symlinks could move a path out of its root.
    return Path(os.path.normpath(path.absolute()))


def create_scanner(
    languages: Sequence[str] = (),
    catalog_dirs: Sequence[Path] = (),
    ignore_files: str | None = None,
    ignore_api_types: str | None = None,
) -> Scanner:
    """
    Creates a scanner for `languages` (default: all). Catalogs are loaded from
    the built-in catalog directory and then from each of `catalog_dirs`, which
    use the same `<dir>/<language>/*.toml` layout.
    """
    names = list(languages) or available_languages()
    ignore = re.compile(ignore_api_types, re.IGNORECASE) if ignore_api_types else None
    catalogs = {}
    for name in names:
        catalog = Catalog(ignore)
        for directory in [BUILTIN_CATALOGS, *catalog_dirs]:
            catalog.add_dir(directory / name)
        catalogs[name] = catalog
    return Scanner([load_plugin(name) for name in names], catalogs, ignore_files)
