from __future__ import annotations

import functools
import json
import re
import signal
import sys
from collections.abc import Callable, Generator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path
from types import FrameType

import click
from click.shell_completion import CompletionItem
from click_help_colors import HelpColorsGroup
from loguru import logger

from . import log
from . import report as reports
from .build import build_catalog
from .cache import Cache, CacheError
from .catalog import CatalogError
from .languages import available_languages, load_plugin
from .registry import default_registry
from .remote import (
    CloneError,
    GitNotFoundError,
    InvalidRemoteError,
    Remote,
    UnknownHostError,
    check_out,
    is_remote,
    parse_remote,
)
from .scanner import (
    NotFileOrDirectoryError,
    Root,
    ScanResult,
    ScanRoot,
    UnknownFileTypeError,
    create_scanner,
)

HELP_COLORS = {"help_headers_color": "yellow", "help_options_color": "blue"}
LANGUAGE = click.Choice(available_languages())
DEFAULT_CACHE = Path("cryptogrep.db")

EXCLUDE = click.option(
    "--exclude",
    "excludes",
    metavar="PATTERN",
    multiple=True,
    help="Skip files and directories matching this gitignore-like pattern.",
)


def check_regex(
    context: click.Context, parameter: click.Parameter, value: str | None
) -> str | None:
    """Rejects a value that is not a valid regular expression."""
    if value is not None:
        try:
            re.compile(value)
        except re.error as e:
            raise click.BadParameter(
                f"'{value}' is not a valid regular expression: {e}"
            ) from e
    return value


IGNORE_ALGORITHMS = click.option(
    "--ignore-algorithms",
    metavar="REGEX",
    callback=check_regex,
    help="Ignore findings whose algorithm matches this pattern.",
)


def _exit(signum: int, frame: FrameType | None) -> None:
    sys.exit(128 + signum)


@contextmanager
def exiting_on_termination() -> Generator[None]:
    """
    Turns SIGTERM and SIGHUP into `SystemExit(128 + <signal number>)`, the
    status a shell reports for a process killed by the signal, so that
    temporary checkouts are removed and git is stopped before cryptogrep
    exits. A signal that is ignored, e.g. SIGHUP under `nohup`, stays
    ignored.
    """
    previous = {
        signum: signal.getsignal(signum) for signum in (signal.SIGTERM, signal.SIGHUP)
    }
    for signum, handler in previous.items():
        if handler == signal.SIG_DFL:
            signal.signal(signum, _exit)
    try:
        yield
    finally:
        for signum, handler in previous.items():
            if handler == signal.SIG_DFL:
                signal.signal(signum, handler)


class PathOrRemote(click.ParamType):
    """An existing file or directory, or a remote Git repository."""

    name = "path"

    def __init__(self) -> None:
        self._path = click.Path(exists=True, path_type=Path)

    def convert(
        self, value: str, param: click.Parameter | None, ctx: click.Context | None
    ) -> Path | Remote:
        if not is_remote(value):
            return self._path.convert(value, param, ctx)
        try:
            return parse_remote(value)
        except UnknownHostError as e:
            raise click.UsageError(
                f"'{e.host}' is not a supported Git host; "
                "use github.com, gitlab.com, bitbucket.org or codeberg.org",
                ctx,
            ) from e
        except InvalidRemoteError as e:
            raise click.UsageError(f"'{e.spec}' is not a repository URL", ctx) from e

    def shell_complete(
        self, ctx: click.Context, param: click.Parameter, incomplete: str
    ) -> list[CompletionItem]:
        return self._path.shell_complete(ctx, param, incomplete)


@dataclass(frozen=True)
class ScanOptions:
    """The options shared by `scan` and the `report` commands."""

    languages: tuple[str, ...]
    paths: tuple[Path | Remote, ...]
    catalog_dirs: tuple[Path, ...]
    excludes: tuple[str, ...]
    ignore_algorithms: str | None
    cache_path: Path
    no_cache: bool

    def scan(self) -> ScanResult:
        """
        Scans the paths, turning errors into messages for the user. Remote
        repositories are cloned into temporary directories, which are
        removed afterwards, also on SIGTERM and SIGHUP, and their files are
        never cached. A commit of a repository given more than once is
        scanned once.
        """
        try:
            with exiting_on_termination():
                return self._scan()
        except CloneError as e:
            raise click.ClickException(f"cannot clone '{e.url}'") from e
        except GitNotFoundError as e:
            raise click.ClickException("failed to run git") from e
        except CatalogError as e:
            raise click.ClickException(str(e)) from e
        except CacheError as e:
            raise click.ClickException(f"{e}; delete it or pass --no-cache") from e
        except UnknownFileTypeError as e:
            raise click.UsageError(
                f"cannot tell the language of '{e.path}'; "
                "pass one -l/--language to scan it"
            ) from e
        except NotFileOrDirectoryError as e:
            raise click.UsageError(str(e)) from e

    def _scan(self) -> ScanResult:
        scanner = create_scanner(
            self.languages,
            self.catalog_dirs,
            self.excludes,
            self.ignore_algorithms,
        )
        paths = self.paths or (Path("."),)
        local = [path for path in paths if isinstance(path, Path)]
        # Fail on bad paths before cloning or creating the cache file.
        scanner.check(local)
        with ExitStack() as stack:
            roots: list[Root] = []
            cloned: set[tuple[str, str | None]] = set()
            scanned: set[tuple[str, str]] = set()
            for path in paths:
                if isinstance(path, Path):
                    roots.append(path)
                    continue
                # The same repository at the same ref, perhaps written
                # differently, is cloned once.
                if (path.web_url, path.ref) in cloned:
                    continue
                cloned.add((path.web_url, path.ref))
                with ExitStack() as checkout:
                    origin = checkout.enter_context(check_out(path))
                    # Another ref may name a commit already checked out; its
                    # checkout is removed at once.
                    if (origin.web_url, origin.commit) in scanned:
                        continue
                    scanned.add((origin.web_url, origin.commit))
                    logger.info(f"scanning '{origin.web_url}' at {origin.commit}")
                    roots.append(ScanRoot(origin.root, origin))
                    stack.push(checkout.pop_all())
            if self.no_cache or not local:
                return scanner.scan(roots)
            cache = stack.enter_context(Cache(self.cache_path))
            return scanner.scan(roots, cache)


SCAN_OPTIONS = [
    click.option(
        "--language",
        "-l",
        "languages",
        type=LANGUAGE,
        multiple=True,
        help="Only scan this language (default is all languages).",
    ),
    click.argument(
        "paths",
        nargs=-1,
        type=PathOrRemote(),
    ),
    click.option(
        "--catalog",
        "catalog_dirs",
        type=click.Path(exists=True, file_okay=False, path_type=Path),
        metavar="PATH",
        multiple=True,
        help="Extra catalog directory, laid out as <dir>/<language>/*.json.",
    ),
    EXCLUDE,
    IGNORE_ALGORITHMS,
    click.option(
        "--cache-path",
        "-c",
        type=click.Path(dir_okay=False, path_type=Path),
        default=DEFAULT_CACHE,
        metavar="PATH",
        help=f"Path to cache (default is './{DEFAULT_CACHE}').",
    ),
    click.option(
        "--no-cache",
        is_flag=True,
        help="Do not read or write the cache.",
    ),
]


def scan_options(command: Callable[..., None]) -> Callable[..., None]:
    """
    Adds the shared scanning options to `command`, which receives them as a
    `ScanOptions` followed by its own options.
    """

    @functools.wraps(command)
    def wrapper(
        languages: tuple[str, ...],
        paths: tuple[Path | Remote, ...],
        catalog_dirs: tuple[Path, ...],
        excludes: tuple[str, ...],
        ignore_algorithms: str | None,
        cache_path: Path,
        no_cache: bool,
        # The command's own options. Every one of them is a `str` today; a
        # command that adds an option of another type must change this
        # annotation, since ty cannot check it against the option.
        **own: str,
    ) -> None:
        options = ScanOptions(
            languages,
            paths,
            catalog_dirs,
            excludes,
            ignore_algorithms,
            cache_path,
            no_cache,
        )
        command(options, **own)

    decorated: Callable[..., None] = wrapper
    for option in reversed(SCAN_OPTIONS):
        decorated = option(decorated)
    return decorated


def exit_if_unreadable(unreadable: list[Path]) -> None:
    """Summarises paths that could not be read and exits with status 1."""
    if unreadable:
        count = len(unreadable)
        click.echo(
            f"could not read {count} path{'s' if count != 1 else ''} "
            "(see warnings above)",
            err=True,
        )
        click.get_current_context().exit(1)


@click.group(cls=HelpColorsGroup, **HELP_COLORS)
def main() -> None:
    """Inventory cryptographic API use in source code."""
    try:
        log.init()
    except log.InvalidLevelError as e:
        raise click.UsageError(str(e)) from e


@main.command()
@scan_options
def scan(options: ScanOptions) -> None:
    """
    Scan PATHS (files, directories or remote Git repositories, default '.')
    and print findings as JSON. Symlinked directories are not followed.
    """
    result = options.scan()
    registry = default_registry()
    findings = [finding.to_dict(registry) for finding in result.findings]
    click.echo(json.dumps(findings, indent=4))
    exit_if_unreadable(result.unreadable)


@main.group(cls=HelpColorsGroup, **HELP_COLORS)
def report() -> None:
    """Scan source code and print a report."""


@report.command("libraries")
@scan_options
def libraries(options: ScanOptions) -> None:
    """
    Report cryptographic use, ordered by library. Scans PATHS (files,
    directories or remote Git repositories, default '.').
    """
    result = options.scan()
    click.echo(reports.libraries_report(result.findings))
    exit_if_unreadable(result.unreadable)


@report.command("hotspots")
@scan_options
def hotspots(options: ScanOptions) -> None:
    """
    Report files containing cryptographic use. Scans PATHS (files,
    directories or remote Git repositories, default '.').
    """
    result = options.scan()
    click.echo(reports.hotspots_report(result.findings))
    exit_if_unreadable(result.unreadable)


@report.command("algorithm")
@scan_options
@click.option(
    "--algorithm",
    "-a",
    default="*",
    metavar="GLOB",
    help="Only report algorithms matching this pattern (default is '*').",
)
def algorithm(options: ScanOptions, algorithm: str) -> None:
    """
    Report cryptographic use, ordered by algorithm. Scans PATHS (files,
    directories or remote Git repositories, default '.').
    """
    result = options.scan()
    click.echo(reports.algorithm_report(result.findings, algorithm))
    exit_if_unreadable(result.unreadable)


@report.command("operation")
@scan_options
@click.option(
    "--operation",
    "-o",
    default="*",
    metavar="GLOB",
    help="Only report operations matching this pattern (default is '*').",
)
def operation(options: ScanOptions, operation: str) -> None:
    """
    Report cryptographic use, ordered by operation. Scans PATHS (files,
    directories or remote Git repositories, default '.').
    """
    result = options.scan()
    click.echo(reports.operation_report(result.findings, operation))
    exit_if_unreadable(result.unreadable)


@main.command()
@click.option(
    "--language",
    "-l",
    type=LANGUAGE,
    required=True,
    help="Source code language of the library.",
)
@click.option(
    "--library-name",
    "-n",
    required=True,
    metavar="NAME",
    help="Name of the library.",
)
@click.option(
    "--library-version",
    required=True,
    metavar="VERSION",
    help="Version of the library the catalog describes.",
)
@click.argument(
    "path",
    default=Path("."),
    type=click.Path(exists=True, path_type=Path),
)
@click.option(
    "--library-prefix",
    default="",
    metavar="PREFIX",
    help="Prefix added to all module names.",
)
@EXCLUDE
def build(
    language: str,
    library_name: str,
    library_version: str,
    path: Path,
    library_prefix: str,
    excludes: tuple[str, ...],
) -> None:
    """
    Build a catalog from a library's source code and print it. PATH is the
    library's root directory or a single file (default '.').
    """
    try:
        result = build_catalog(
            load_plugin(language),
            path,
            library_name,
            library_version,
            library_prefix,
            excludes,
        )
    except NotFileOrDirectoryError as e:
        raise click.UsageError(str(e)) from e
    click.echo(result.catalog, nl=False)
    exit_if_unreadable(result.unreadable)
