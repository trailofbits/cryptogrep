from __future__ import annotations

import functools
import json
import re
import signal
import sys
import uuid
from collections.abc import Callable, Generator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from io import TextIOWrapper
from pathlib import Path
from types import FrameType
from typing import Any

import click
from click.shell_completion import CompletionItem
from click_help_colors import HelpColorsGroup
from loguru import logger

from . import __version__, cbom, log, sarif
from . import report as reports
from .build import AmbiguousCaseError, build_catalog
from .cache import Cache, CacheError
from .catalog import CatalogError
from .languages import available_languages, load_plugin, shared_catalogs
from .model import Finding
from .plugin import LanguagePlugin
from .policy import Checker, PolicyError, Status, load_policies
from .registry import Registry, default_registry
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

STATUS_CHOICE = click.Choice(["violations", "unknown"])
FORMAT = click.Choice(["json", "cbom", "sarif"])
STATUSES = {"violations": Status.VIOLATION, "unknown": Status.UNKNOWN}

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
    On POSIX, turns SIGTERM and SIGHUP into `SystemExit(128 + <signal number>)`, the
    status a shell reports for a process killed by the signal, so that
    temporary checkouts are removed and git is stopped before cryptogrep
    exits. A signal that is ignored, e.g. SIGHUP under `nohup`, stays
    ignored. On Windows, leave Ctrl-C to Python and Click.
    """
    if sys.platform == "win32":
        yield
        return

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
class Run:
    """The findings of a scan, with their policy results."""

    findings: list[Finding]  # after --only
    unreadable: list[Path]
    checker: Checker | None  # None without --policy
    failing: dict[Status, int]  # findings per --fail-on status, over the whole scan
    shown: frozenset[Status]  # the --only statuses, else every status but ok

    def flagged(self, finding: Finding) -> bool:
        return self.checker is not None and self.checker.flagged(finding)

    def to_dict(self, finding: Finding, registry: Registry) -> dict[str, Any]:
        """`finding.to_dict(registry)`, plus `policies` with --policy."""
        data = finding.to_dict(registry)
        if self.checker is not None:
            data["policies"] = [r.to_dict() for r in self.checker.results(finding)]
        return data

    def exit(self) -> None:
        """
        Prints the summary of unreadable paths, then one line per --fail-on
        status that some finding has (violations first). Exits with status
        3 if a --fail-on status matched, else 1 if paths were unreadable.
        """
        unreadable = summarise_unreadable(self.unreadable)
        violations = self.failing.get(Status.VIOLATION, 0)
        unknown = self.failing.get(Status.UNKNOWN, 0)
        if violations:
            click.echo(
                f"{_findings(violations)} "
                f"{'violates' if violations == 1 else 'violate'} policies",
                err=True,
            )
        if unknown:
            click.echo(
                f"{_findings(unknown)} {'has' if unknown == 1 else 'have'} "
                "an unknown policy status",
                err=True,
            )
        if violations or unknown:
            click.get_current_context().exit(3)
        if unreadable:
            click.get_current_context().exit(1)


def _findings(count: int) -> str:
    return f"{count} finding{'s' if count != 1 else ''}"


@dataclass(frozen=True)
class ScanOptions:
    """The options shared by `scan` and the `report` commands."""

    languages: tuple[str, ...]
    paths: tuple[Path | Remote, ...]
    catalog_dirs: tuple[Path, ...]
    excludes: tuple[str, ...]
    ignore_algorithms: str | None
    policies: tuple[Path, ...]
    only: tuple[str, ...]
    fail_on: tuple[str, ...]
    cache_path: Path
    no_cache: bool

    def run(self) -> Run:
        """
        Loads the policies, scans, and keeps the findings that pass --only.
        Policy errors are reported before any file is read.
        """
        if self.only and not self.policies:
            raise click.UsageError("--only needs --policy")
        if self.fail_on and not self.policies:
            raise click.UsageError("--fail-on needs --policy")
        registry = default_registry()
        try:
            policies = load_policies(self.policies, registry)
        except PolicyError as e:
            raise click.ClickException(str(e)) from e
        result = self.scan()
        if not policies:
            return Run(result.findings, result.unreadable, None, {}, frozenset())
        checker = Checker(policies, registry)
        failing = {
            STATUSES[name]: sum(
                checker.keeps(f, {STATUSES[name]}) for f in result.findings
            )
            for name in self.fail_on
        }
        findings = result.findings
        shown = frozenset(STATUSES[name] for name in self.only or STATUSES)
        if self.only:
            findings = [f for f in findings if checker.keeps(f, shown)]
        return Run(findings, result.unreadable, checker, failing, shown)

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


def _catalog_help() -> str:
    """The help of `--catalog`, which names the languages that read others' catalogs."""
    notes = [
        f"{name.capitalize()} reads "
        + ", ".join(f"<dir>/{catalog}/" for catalog in catalogs)
        for name, catalogs in shared_catalogs().items()
    ]
    note = f" ({'; '.join(notes)})" if notes else ""
    return f"Extra catalog directory, laid out as <dir>/<language>/*.json{note}."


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
        help=_catalog_help(),
    ),
    EXCLUDE,
    IGNORE_ALGORITHMS,
    click.option(
        "--policy",
        "policies",
        type=click.Path(exists=True, dir_okay=False, path_type=Path),
        metavar="PATH",
        multiple=True,
        help="Check findings against the policy in this file.",
    ),
    click.option(
        "--only",
        type=STATUS_CHOICE,
        multiple=True,
        help="Only report findings with this policy status.",
    ),
    click.option(
        "--fail-on",
        type=STATUS_CHOICE,
        multiple=True,
        help="Exit with status 3 if a finding has this policy status.",
    ),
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
        policies: tuple[Path, ...],
        only: tuple[str, ...],
        fail_on: tuple[str, ...],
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
            policies,
            only,
            fail_on,
            cache_path,
            no_cache,
        )
        command(options, **own)

    decorated: Callable[..., None] = wrapper
    for option in reversed(SCAN_OPTIONS):
        decorated = option(decorated)
    return decorated


def summarise_unreadable(unreadable: list[Path]) -> bool:
    """Summarises paths that could not be read; returns whether there were any."""
    if unreadable:
        count = len(unreadable)
        click.echo(
            f"could not read {count} path{'s' if count != 1 else ''} "
            "(see warnings above)",
            err=True,
        )
    return bool(unreadable)


def run() -> None:
    """Runs the installed command and python -m cryptogrep."""
    if sys.platform == "win32":
        for stream, original in (
            (sys.stdout, sys.__stdout__),
            (sys.stderr, sys.__stderr__),
        ):
            if (
                stream is original
                and isinstance(stream, TextIOWrapper)
                and not stream.isatty()
            ):
                stream.reconfigure(encoding="utf-8", errors=stream.errors)
    # Patterns such as --exclude "*.go" must reach the command unchanged.
    main(windows_expand_args=False)


@click.group(cls=HelpColorsGroup, **HELP_COLORS)
def main() -> None:
    """Inventory cryptographic API use in source code."""
    try:
        log.init()
    except log.InvalidLevelError as e:
        raise click.UsageError(str(e)) from e


@main.command()
@scan_options
@click.option(
    "--format",
    "output_format",
    type=FORMAT,
    default="json",
    help=(
        "Output format: json (default), cbom (CycloneDX 1.7) or sarif (SARIF 2.1.0)."
    ),
)
def scan(options: ScanOptions, output_format: str) -> None:
    """
    Scan files, directories or remote Git repositories (default '.') and
    print findings as JSON, as a CycloneDX CBOM, or as SARIF.
    """
    run = options.run()
    registry = default_registry()
    if output_format == "cbom":
        output: object = cbom.document(
            run.findings,
            registry,
            tool_version=__version__,
            serial=uuid.uuid4(),
            timestamp=datetime.now(UTC),
        )
    elif output_format == "sarif":
        output = sarif.document(
            run.findings,
            run.checker,
            run.shown,
            tool_version=__version__,
            working_directory=Path.cwd(),
        )
    else:
        output = [run.to_dict(finding, registry) for finding in run.findings]
    click.echo(json.dumps(output, indent=4))
    run.exit()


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
    run = options.run()
    click.echo(reports.libraries_report(run.findings, run.flagged))
    run.exit()


@report.command("algorithms")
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
    run = options.run()
    click.echo(reports.algorithm_report(run.findings, algorithm, run.flagged))
    run.exit()


@report.command("operations")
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
    run = options.run()
    click.echo(reports.operation_report(run.findings, operation, run.flagged))
    run.exit()


@report.command(
    "policy",
    short_help="Report the findings that violate each policy rule, and those "
    "whose status is unknown.",
)
@scan_options
def policy(options: ScanOptions) -> None:
    """
    Report the findings that violate each policy rule, and those whose
    status is unknown. Scans PATHS (files, directories or remote Git
    repositories, default '.').
    """
    if not options.policies:
        raise click.UsageError("report policy needs --policy")
    run = options.run()
    assert run.checker is not None
    click.echo(reports.policy_report(run.findings, run.checker.results, run.shown))
    run.exit()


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
@click.option(
    "--types-from",
    "type_roots",
    multiple=True,
    metavar="PATH",
    type=click.Path(exists=True, file_okay=False, path_type=Path),
    help="Read the types that the library's types extend from source code under "
    "this directory.",
)
@click.option(
    "--field",
    "fields",
    multiple=True,
    metavar="PATTERN",
    help="Report uses of fields matching this pattern, e.g. 'crypto/tls.Config.*'.",
)
@click.option(
    "--private",
    "private",
    multiple=True,
    metavar="PATTERN",
    help="Report uses of private names matching this pattern, e.g. "
    "'ssl._create_unverified_context'.",
)
@click.option(
    "--constant",
    "constants",
    multiple=True,
    metavar="PATTERN",
    help="Report uses of constants (C/C++ object-like macros and enum values) "
    "matching this pattern, e.g. 'openssl/obj_mac.h.NID_sha*'.",
)
@click.option(
    "--grammar",
    metavar="NAME",
    help="Parse every file of the library with this grammar of the language "
    "(e.g. 'c' for C headers) instead of choosing one by file extension.",
)
@EXCLUDE
def build(
    language: str,
    library_name: str,
    library_version: str,
    path: Path,
    library_prefix: str,
    type_roots: tuple[Path, ...],
    fields: tuple[str, ...],
    private: tuple[str, ...],
    constants: tuple[str, ...],
    grammar: str | None,
    excludes: tuple[str, ...],
) -> None:
    """
    Build a catalog from a library's source code and print it. PATH is the
    library's root directory or a single file (default '.').
    """
    plugin = load_plugin(language)
    if type(plugin).definitions is LanguagePlugin.definitions:
        raise click.UsageError(
            f"{plugin.name} cannot build catalogs; it reads the "
            f"{', '.join(plugin.catalogs)} catalogs, so build them with "
            f"-l {plugin.catalogs[0]}"
        )
    if grammar is not None and grammar not in plugin.grammars:
        *rest, last = plugin.grammars
        names = f"{', '.join(rest)} or {last}" if rest else last
        raise click.UsageError(
            f"'{grammar}' is not a grammar of {language} (use {names})"
        )
    try:
        result = build_catalog(
            plugin,
            path,
            library_name,
            library_version,
            library_prefix,
            excludes,
            type_roots,
            fields,
            grammar,
            constants,
            private,
        )
    except (NotFileOrDirectoryError, AmbiguousCaseError) as e:
        raise click.UsageError(str(e)) from e
    click.echo(result.catalog, nl=False)
    if summarise_unreadable(result.unreadable):
        click.get_current_context().exit(1)
