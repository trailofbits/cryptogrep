from __future__ import annotations

import functools
import json
import re
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path

import click
from click.shell_completion import CompletionItem
from click_help_colors import HelpColorsGroup

from . import log
from . import report as reports
from .build import Classifier, build_catalog
from .cache import Cache, CacheError
from .catalog import CatalogError
from .languages import available_languages, load_plugin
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


IGNORE_API_TYPES = click.option(
    "--ignore-api-types",
    metavar="REGEX",
    callback=check_regex,
    help="Ignore API types matching this pattern.",
)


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
    ignore_api_types: str | None
    cache_path: Path
    no_cache: bool

    def scan(self) -> ScanResult:
        """
        Scans the paths, turning errors into messages for the user. Remote
        repositories are cloned into temporary directories, which are
        removed afterwards, and their files are never cached.
        """
        try:
            scanner = create_scanner(
                self.languages, self.catalog_dirs, self.excludes, self.ignore_api_types
            )
            paths = self.paths or (Path("."),)
            local = [path for path in paths if isinstance(path, Path)]
            # Fail on bad paths before cloning or creating the cache file.
            scanner.check(local)
            with ExitStack() as stack:
                roots: list[Root] = []
                for path in paths:
                    if isinstance(path, Path):
                        roots.append(path)
                    else:
                        origin = stack.enter_context(check_out(path))
                        roots.append(ScanRoot(origin.root, origin))
                if self.no_cache or not local:
                    return scanner.scan(roots)
                cache = stack.enter_context(Cache(self.cache_path))
                return scanner.scan(roots, cache)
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
        help="Extra catalog directory, laid out as <dir>/<language>/*.toml.",
    ),
    EXCLUDE,
    IGNORE_API_TYPES,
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
        ignore_api_types: str | None,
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
            ignore_api_types,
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
    click.echo(json.dumps([finding.to_dict() for finding in result.findings], indent=4))
    exit_if_unreadable(result.unreadable)


@main.group(cls=HelpColorsGroup, **HELP_COLORS)
def report() -> None:
    """Scan source code and print a report."""


@report.command("libraries")
@scan_options
def libraries(options: ScanOptions) -> None:
    """
    Report the API types used from each library. Scans PATHS (files,
    directories or remote Git repositories, default '.').
    """
    result = options.scan()
    click.echo(reports.libraries_report(result.findings))
    exit_if_unreadable(result.unreadable)


@report.command("hotspots")
@scan_options
def hotspots(options: ScanOptions) -> None:
    """
    Report the files that use each API type the most. Scans PATHS (files,
    directories or remote Git repositories, default '.').
    """
    result = options.scan()
    click.echo(reports.hotspots_report(result.findings))
    exit_if_unreadable(result.unreadable)


@report.command("api-type")
@scan_options
@click.option(
    "--api-type",
    "-t",
    default="**/*",
    metavar="GLOB",
    help=(
        "Only report API types matching this pattern, which matches from the "
        "right (default is '**/*')."
    ),
)
def api_type(options: ScanOptions, api_type: str) -> None:
    """
    Report every use of the API types matching --api-type. Scans PATHS
    (files, directories or remote Git repositories, default '.').
    """
    result = options.scan()
    click.echo(reports.api_type_report(result.findings, api_type))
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
@IGNORE_API_TYPES
def build(
    language: str,
    library_name: str,
    path: Path,
    library_prefix: str,
    excludes: tuple[str, ...],
    ignore_api_types: str | None,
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
            library_prefix,
            excludes,
            Classifier(ignore_api_types=ignore_api_types),
        )
    except NotFileOrDirectoryError as e:
        raise click.UsageError(str(e)) from e
    click.echo(result.catalog, nl=False)
    exit_if_unreadable(result.unreadable)
