from __future__ import annotations

import json
import logging
from pathlib import Path

import click

from .languages import available_languages
from .scanner import create_scanner


@click.group()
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
@click.option(
    "--source-path",
    "-p",
    "source_paths",
    type=click.Path(exists=True, path_type=Path),
    multiple=True,
    default=[Path(".")],
    help="File or directory to scan (default is '.').",
)
@click.option(
    "--catalog",
    "catalog_dirs",
    type=click.Path(exists=True, file_okay=False, path_type=Path),
    multiple=True,
    help="Extra catalog directory, laid out as <dir>/<language>/*.toml.",
)
@click.option(
    "--ignore-files", metavar="GLOB", help="Ignore paths matching this pattern."
)
@click.option(
    "--ignore-api-types",
    metavar="REGEX",
    help="Ignore API types matching this pattern.",
)
def scan(
    languages: tuple[str, ...],
    source_paths: tuple[Path, ...],
    catalog_dirs: tuple[Path, ...],
    ignore_files: str | None,
    ignore_api_types: str | None,
) -> None:
    """Scan source code and print findings as JSON."""
    scanner = create_scanner(languages, catalog_dirs, ignore_files, ignore_api_types)
    findings = scanner.scan(source_paths)
    click.echo(json.dumps([finding.to_dict() for finding in findings], indent=2))
