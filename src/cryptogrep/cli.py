from __future__ import annotations

import json
import logging
from pathlib import Path

import click
from click_help_colors import HelpColorsGroup

from .catalog import CatalogError
from .languages import available_languages
from .scanner import UnknownFileTypeError, create_scanner


@click.group(
    cls=HelpColorsGroup, help_headers_color="yellow", help_options_color="blue"
)
@click.option("-v", "--verbose", count=True, help="Log more (repeat for debug output).")
def main(verbose: int) -> None:
    """Inventory cryptographic API use in source code."""
    level = {0: logging.WARNING, 1: logging.INFO}.get(verbose, logging.DEBUG)
    logging.basicConfig(level=level, format="%(levelname)s %(message)s")


@main.command()
@click.option(
    "--language",
    "-l",
    "languages",
    type=click.Choice(available_languages()),
    multiple=True,
    help="Only scan this language (default: all).",
)
@click.argument(
    "paths",
    nargs=-1,
    type=click.Path(exists=True, path_type=Path),
)
@click.option(
    "--catalog",
    "catalog_dirs",
    type=click.Path(exists=True, file_okay=False, path_type=Path),
    metavar="PATH",
    multiple=True,
    help="Extra catalog directory, laid out as <dir>/<language>/*.toml.",
)
@click.option(
    "--exclude",
    "excludes",
    metavar="PATTERN",
    multiple=True,
    help=(
        "Skip files and directories matching this gitignore-like pattern, "
        "relative to each scanned directory (repeatable). A pattern without "
        "a slash matches at any depth."
    ),
)
@click.option(
    "--ignore-api-types",
    metavar="REGEX",
    help="Ignore API types matching this pattern.",
)
def scan(
    languages: tuple[str, ...],
    paths: tuple[Path, ...],
    catalog_dirs: tuple[Path, ...],
    excludes: tuple[str, ...],
    ignore_api_types: str | None,
) -> None:
    """
    Scan PATHS (files or directories, default '.') and print findings as
    JSON. Symlinked directories are not followed.
    """
    try:
        scanner = create_scanner(languages, catalog_dirs, excludes, ignore_api_types)
    except CatalogError as e:
        raise click.ClickException(str(e)) from e
    try:
        result = scanner.scan(paths or [Path(".")])
    except UnknownFileTypeError as e:
        raise click.UsageError(
            f"cannot tell the language of {e.path}; pass one -l/--language to scan it"
        ) from e
    click.echo(json.dumps([finding.to_dict() for finding in result.findings], indent=2))
    if result.unreadable:
        count = len(result.unreadable)
        click.echo(
            f"cryptogrep: could not read {count} path{'s' if count != 1 else ''} "
            "(see the warnings above)",
            err=True,
        )
        click.get_current_context().exit(1)
