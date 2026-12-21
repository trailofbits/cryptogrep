from __future__ import annotations

import fnmatch
import os
import re
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, replace
from errno import ELOOP, ENOENT, ENOTDIR
from pathlib import Path
from stat import S_ISREG

from loguru import logger

from cryptogrep.traversal import prune_junctions

from .arguments import Resolved, resolve
from .cache import Cache
from .catalog import Catalog
from .classification import Unknown, Value, columns
from .exclude import Excludes
from .languages import available_languages, load_plugin
from .model import Finding, LocalOrigin, Origin, SourceFile, Syntax, UsageSite
from .plugin import LanguagePlugin
from .registry import default_registry

BUILTIN_CATALOGS = Path(__file__).parent / "catalogs"


@dataclass(frozen=True)
class ScanResult:
    """Sorted findings, and the files and directories that could not be read."""

    findings: list[Finding]
    unreadable: list[Path]


ErrorHandler = Callable[[Path, OSError], None]


@dataclass(frozen=True)
class ScanRoot:
    """
    A file or directory to scan whose files come from `origin`, e.g. a
    checkout of a remote repository with a `GitOrigin`. A plain `Path` to
    scan is a root with a `LocalOrigin`.
    """

    path: Path
    origin: Origin


Root = Path | ScanRoot


def _warn(path: Path, error: OSError) -> None:
    logger.warning(f"cannot read '{path}'")


class UnknownFileTypeError(Exception):
    """A file to scan was named explicitly, but its language is unknown."""

    def __init__(self, path: Path) -> None:
        super().__init__(f"unknown file type: '{path}'")
        self.path = path


class NotFileOrDirectoryError(Exception):
    """A path to scan is neither a file nor a directory, e.g. a device."""

    def __init__(self, path: Path) -> None:
        super().__init__(f"'{path}' is not a file or directory")
        self.path = path


class Scanner:
    """
    Scans files with language plugins and matches their usage sites against
    each language's catalog. `default_plugin`, if given, scans explicitly
    named files whose extension no plugin claims. With `build_files`, the
    files whose names match a plugin's `build_files` patterns are its files
    too (for building catalogs); scans leave them out.
    """

    def __init__(
        self,
        plugins: Sequence[LanguagePlugin],
        catalogs: dict[str, Catalog],
        excludes: Sequence[str] = (),
        default_plugin: LanguagePlugin | None = None,
        build_files: bool = False,
    ) -> None:
        self._plugins = list(plugins)
        self._catalogs = catalogs
        self._excludes = Excludes(excludes)
        self._default_plugin = default_plugin
        self._by_extension = {
            extension: plugin
            for plugin in self._plugins
            for extension in plugin.extensions
        }
        self._build_files = [
            (pattern, plugin)
            for plugin in self._plugins
            if build_files
            for pattern in plugin.build_files
        ]

    def walk(
        self, roots: Sequence[Root], on_error: ErrorHandler = _warn
    ) -> Iterator[tuple[Path, Path, LanguagePlugin]]:
        """
        Yields `(root, path, plugin)` for each file to scan. A root that is a
        file is always scanned. If no plugin claims its extension, the
        default plugin scans it; without one, `UnknownFileTypeError` is
        raised. A root that is neither a file nor a directory, or does not
        exist, raises `NotFileOrDirectoryError`.

        Walks skip directory symlinks and Windows junctions.
        Files and directories matching an exclude pattern are skipped, and
        excluded directories are never entered. A directory that cannot be
        listed is passed to `on_error` and skipped.

        Paths are absolute and normalised but not symlink-resolved, so each
        path stays under its root. A file reached through several paths is
        yielded once, under the first.
        """
        for root, path, plugin, _ in self._walk(roots, on_error):
            yield root, path, plugin

    def _walk(
        self, roots: Sequence[Root], on_error: ErrorHandler
    ) -> Iterator[tuple[Path, Path, LanguagePlugin, Origin]]:
        """Like `walk`, also yielding the origin of each file's root."""
        seen: set[Path] = set()
        for root, origin in map(_scan_root, roots):
            plugin = self._check_root(root)
            if plugin is not None:
                candidates = [(root.parent, root, plugin)]
            else:
                candidates = self._walk_directory(root, on_error)
            for root_dir, path, plugin in candidates:
                try:
                    key = path.resolve()
                except OSError as e:
                    on_error(path, e)
                    continue
                if key not in seen:
                    seen.add(key)
                    yield root_dir, path, plugin, origin

    def check(self, roots: Sequence[Root]) -> None:
        """
        Raises the error that `walk` would raise for `roots`, if any, without
        walking them: `UnknownFileTypeError` or `NotFileOrDirectoryError`.
        """
        for root, _ in map(_scan_root, roots):
            self._check_root(root)

    def _check_root(self, root: Path) -> LanguagePlugin | None:
        """Returns the plugin that scans `root` if it is a file, else None."""
        if root.is_file():
            plugin = self._plugin_for(root) or self._default_plugin
            if plugin is None:
                raise UnknownFileTypeError(root)
            return plugin
        if not root.is_dir():
            raise NotFileOrDirectoryError(root)
        return None

    def _walk_directory(
        self, root: Path, on_error: ErrorHandler
    ) -> Iterator[tuple[Path, Path, LanguagePlugin]]:
        def walk_error(error: OSError) -> None:
            on_error(Path(error.filename), error)

        for directory, dirnames, filenames in os.walk(root, onerror=walk_error):
            relative = Path(directory).relative_to(root).as_posix()
            prefix = "" if relative == "." else relative + "/"
            # Sorting each directory keeps the choice among duplicate paths
            # deterministic; findings are sorted at the end anyway.
            dirnames[:] = sorted(
                name
                for name in dirnames
                if not self._excluded(prefix + name, is_dir=True)
            )
            prune_junctions(directory, dirnames, on_error)
            for name in dirnames:
                if Path(directory, name).is_symlink():
                    logger.info(f"not following symlink '{prefix + name}'")
            for name in sorted(filenames):
                plugin = self._plugin_for(Path(name))
                if plugin is None or self._excluded(prefix + name, is_dir=False):
                    continue
                path = Path(directory, name)
                try:
                    # Path.is_file() can hide permission errors.
                    is_file = S_ISREG(path.stat().st_mode)
                except OSError as e:
                    if e.errno not in (ENOENT, ENOTDIR, ELOOP):
                        on_error(path, e)
                        continue
                    is_file = False
                if is_file:
                    yield root, path, plugin
                elif path.is_symlink():
                    logger.info(f"not following broken symlink '{prefix + name}'")

    def _excluded(self, relative: str, is_dir: bool) -> bool:
        if self._excludes.match(relative, is_dir):
            logger.debug(f"excluding '{relative}'")
            return True
        return False

    def scan(self, roots: Sequence[Root], cache: Cache | None = None) -> ScanResult:
        """
        Scans `roots`. Files and directories that cannot be read, and files
        nested too deeply for a plugin to scan, are logged, skipped and
        listed in the result; the scan carries on. With a
        `cache`, local files whose usage sites are cached are not parsed
        again. Files with another origin, e.g. in a temporary checkout of a
        remote repository, are neither looked up in nor added to the cache:
        it is keyed by absolute path, and a checkout's path is new each time.
        """
        default = [self._default_plugin] if self._default_plugin else []
        for plugin in {*self._plugins, *default}:
            plugin.start_scan()
        findings: list[Finding] = []
        unreadable: list[Path] = []

        def on_error(path: Path, error: OSError) -> None:
            _warn(path, error)
            unreadable.append(path)

        for root, path, plugin, origin in self._walk(roots, on_error):
            catalog = self._catalogs[plugin.name]
            try:
                file = SourceFile(path, origin)
                local = isinstance(origin, LocalOrigin)
                sites = self._scan_file(
                    root, file, plugin, catalog, cache if local else None
                )
            except OSError as e:
                on_error(path, e)
                continue
            except RecursionError:
                # Plugins walk nested code iteratively, so this is a safety
                # net: one file should not stop the whole scan.
                logger.warning(f"'{path}' is nested too deeply to scan; skipping it")
                unreadable.append(path)
                continue
            findings.extend(_included_findings(root, catalog, sites))
        return ScanResult(sorted(findings, key=Finding.sort_key), unreadable)

    def _scan_file(
        self,
        root: Path,
        file: SourceFile,
        plugin: LanguagePlugin,
        catalog: Catalog,
        cache: Cache | None,
    ) -> list[UsageSite]:
        # Plugins read type information from the catalog, so the sites depend
        # on the catalog's data as well as on the plugin.
        fingerprint = f"{plugin.fingerprint}:{catalog.fingerprint}"
        if cache is not None:
            sites = cache.get(file, fingerprint)
            if sites is not None:
                relative = file.path.relative_to(root).as_posix()
                logger.info(f"using cached results for '{relative}'")
                return sites
        # A checkout's temporary path means nothing to the user; its files
        # are shown relative to the repository, the root.
        local = isinstance(file.origin, LocalOrigin)
        display = file.path if local else file.path.relative_to(root).as_posix()
        logger.info(f"parsing '{display}'")
        result = plugin.scan_file(file, catalog)
        if result.dependencies.get(file.path) is None:
            # A cache entry without it would stay valid whatever the file holds.
            raise ValueError(
                f"the {plugin.name} plugin did not record the digest of '{file.path}'"
            )
        if cache is not None:
            cache.put(file, fingerprint, result)
        return result.sites

    def _plugin_for(self, path: Path) -> LanguagePlugin | None:
        for pattern, plugin in self._build_files:
            if fnmatch.fnmatchcase(path.name, pattern):
                return plugin
        return self._by_extension.get(path.suffix.removeprefix("."))


# Setting a data property alone can configure these operations. A call
# that consumes an options object supplies separate execution evidence.
_CONFIGURED_OPERATIONS = frozenset(
    {
        "decrypt",
        "encrypt",
        "generate-key",
        "parse",
        "serialize",
        "sign",
        "validate",
        "verify",
    }
)

# Inspecting a field does not run the operation its value configures.
# A property getter can also produce a serialized representation.
_READ_OPERATIONS = {
    Syntax.READ: frozenset({"inspect"}),
    Syntax.GETTER: frozenset({"inspect", "serialize"}),
}


def _site_operation(syntax: Syntax | None, operation: Value | None) -> Value | None:
    """Keep only the catalog operations supported by the site's syntax."""
    if syntax is Syntax.REFERENCE:
        return None
    if operation is None or isinstance(operation, Unknown):
        return operation
    if syntax is not Syntax.PROPERTY_WRITE and syntax not in _READ_OPERATIONS:
        return operation
    choices = operation if isinstance(operation, frozenset) else frozenset({operation})
    if syntax is Syntax.PROPERTY_WRITE:
        matches = frozenset(
            "configure" if op in _CONFIGURED_OPERATIONS else op for op in choices
        )
    else:
        matches = choices & _READ_OPERATIONS[syntax]
    if len(matches) == 1:
        return next(iter(matches))
    return matches or None


def _included_findings(
    root: Path, catalog: Catalog, sites: Sequence[UsageSite]
) -> Iterator[Finding]:
    """Apply exclusions after resolving the names of all sites in the file."""
    for site, results in zip(sites, resolve(catalog, sites), strict=True):
        for result in results:
            finding = _finding(root, catalog, site, result)
            if not catalog.ignores(finding.report_algorithm):
                yield finding


def _finding(
    root: Path, catalog: Catalog, site: UsageSite, result: Resolved
) -> Finding:
    """A reference names the symbol without performing its catalog operation."""
    c = result.classification
    shown = result.columns
    reference = site.syntax is Syntax.REFERENCE
    if c is not None:
        operation = _site_operation(site.syntax, c.operation)
        if operation != c.operation:
            c = replace(c, operation=operation)
            shown = columns(c, catalog.registry)
    return Finding(
        location=site.location,
        root=root,
        text=site.text,
        library=result.hit.library,
        module=result.hit.module,
        symbol=result.hit.symbol,
        classification=c,
        columns=shown,
        evidence=result.evidence,
        type_reference=reference
        and not site.construction
        and catalog.is_type(site.target),
        syntax=site.syntax,
        construction=site.construction,
    )


def _scan_root(root: Root) -> tuple[Path, Origin]:
    """Returns the normalised path and the origin of a root to scan."""
    if isinstance(root, ScanRoot):
        return _normalise(root.path), root.origin
    return _normalise(root), LocalOrigin()


def _normalise(path: Path) -> Path:
    # Not `resolve()`: following symlinks could move a path out of its root.
    return Path(os.path.abspath(path))


def create_scanner(
    languages: Sequence[str] = (),
    catalog_dirs: Sequence[Path] = (),
    excludes: Sequence[str] = (),
    ignore_algorithms: str | None = None,
) -> Scanner:
    """
    Creates a scanner for `languages` (default: all). Catalogs and
    classification files are loaded from the built-in catalog directory and
    from each of `catalog_dirs`, which use the same `<dir>/<language>/*.json`
    layout; each plugin reads the directories its `catalogs` lists, and
    plugins that list the same ones share one catalog. Findings whose
    algorithm column matches `ignore_algorithms` are left out. If exactly
    one language is requested, it scans explicitly named files of unknown
    type.
    """
    requested = list(dict.fromkeys(languages))
    names = requested or available_languages()
    ignore = re.compile(ignore_algorithms, re.IGNORECASE) if ignore_algorithms else None
    registry = default_registry()
    plugins = [load_plugin(name) for name in names]
    # Plugins that read the same catalog directories share one catalog.
    shared: dict[tuple[str, ...], Catalog] = {}
    catalogs: dict[str, Catalog] = {}
    for plugin in plugins:
        if plugin.catalogs not in shared:
            catalog = Catalog(registry, ignore)
            builtin = [BUILTIN_CATALOGS / d for d in plugin.catalogs]
            catalog.add_dirs(
                [*builtin, *(c / d for c in catalog_dirs for d in plugin.catalogs)],
                prevalidated=builtin,
            )
            shared[plugin.catalogs] = catalog
        catalogs[plugin.name] = shared[plugin.catalogs]
    default_plugin = plugins[0] if len(requested) == 1 else None
    return Scanner(plugins, catalogs, excludes, default_plugin)
