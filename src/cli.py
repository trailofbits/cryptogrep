from cryptogrep.language import Language
from cryptogrep.source_tree import SourceTree
from cryptogrep.evidence import EvidenceEncoder
from cryptogrep.reporter import LibraryReporter, HotspotReporter, ApiGlobReporter

from typing import List
from pathlib import Path
from click_help_colors import HelpColorsGroup

import toml
import json
import click


class KeywordEncoder(toml.TomlEncoder):
    def dump_list(self, input_list):
        # We assume that lists are not nested and only consist of str items.
        result = "[\n"
        items = list()
        for item in input_list:
            items.append(str(self.dump_value(item)))
        for item in sorted(items):
            result += f"  {item},\n"
        result += "]"
        return result


@click.group(
    cls=HelpColorsGroup, help_headers_color="yellow", help_options_color="blue"
)
def cli():
    pass


@cli.group(
    cls=HelpColorsGroup,
    help_headers_color="yellow",
    help_options_color="blue",
    help="Scan code base and generate a report.",
)
def report():
    pass


@report.command("libraries", help="generate report of API types ordered by library.")
@click.option(
    "--language",
    "-l",
    required=True,
    metavar="STR",
    type=str,
    help="source code language.",
)
@click.option(
    "--source-path",
    "-p",
    default=[Path.cwd()],
    type=Path,
    metavar="PATH",
    multiple=True,
    help="path to source root directory (default is '.').",
)
@click.option(
    "--ignore-files",
    type=str,
    default=None,
    metavar="STR",
    help="ignore paths matching the given pattern.",
)
@click.option(
    "--ignore-keywords",
    type=str,
    default=None,
    metavar="STR",
    help="ignore keywords matching the given pattern.",
)
def library(
    language: str, source_path: List[Path], ignore_files: str, ignore_keywords: str
):
    language = Language.from_str(language)
    tree = SourceTree(source_path, language, ignore_files, ignore_keywords)
    api_evd = tree.get_api_evidence()
    print(LibraryReporter().get_report(api_evd))


@report.command("hotspots", help="Generate report of hotspots ordered by API type.")
@click.option(
    "--language",
    "-l",
    required=True,
    metavar="STR",
    type=str,
    help="Source code language.",
)
@click.option(
    "--source-path",
    "-p",
    default=[Path.cwd()],
    type=Path,
    multiple=True,
    metavar="PATH",
    help="Path to source root directory (default is '.').",
)
@click.option(
    "--ignore-files",
    type=str,
    default=None,
    metavar="STR",
    help="Ignore paths matching the given pattern.",
)
@click.option(
    "--ignore-keywords",
    type=str,
    default=None,
    metavar="STR",
    help="Ignore keywords matching the given pattern.",
)
def hotspots(
    language: str, source_path: List[Path], ignore_files: str, ignore_keywords: str
):
    language = Language.from_str(language)
    tree = SourceTree(source_path, language, ignore_files, ignore_keywords)
    api_evd = tree.get_api_evidence()
    print(HotspotReporter().get_report(api_evd))


@report.command("api-type", help="Generate report for a specific family of API types.")
@click.option(
    "--language",
    "-l",
    required=True,
    metavar="STR",
    type=str,
    help="Source code language.",
)
@click.option(
    "--source-path",
    "-p",
    default=[Path.cwd()],
    type=Path,
    multiple=True,
    metavar="PATH",
    help="Path to source root directory (default is '.').",
)
@click.option(
    "--api-type",
    "-t",
    type=str,
    default="**/*",
    metavar="STR",
    help="Include API types matching the given pattern.",
)
@click.option(
    "--ignore-files",
    type=str,
    default=None,
    metavar="STR",
    help="Ignore paths matching the given pattern.",
)
@click.option(
    "--ignore-keywords",
    type=str,
    default=None,
    metavar="STR",
    help="Ignore keywords matching the given pattern.",
)
def api_types(
    language: str,
    source_path: List[Path],
    ignore_files: str,
    ignore_keywords: str,
    api_type: str,
):
    language = Language.from_str(language)
    tree = SourceTree(source_path, language, ignore_files, ignore_keywords)
    api_evd = tree.get_api_evidence()
    print(ApiGlobReporter(api_type).get_report(api_evd))


@cli.command("scan", help="Scan code base for API calls.")
@click.option(
    "--language",
    "-l",
    required=True,
    metavar="STR",
    type=str,
    help="Source code language.",
)
@click.option(
    "--source-path",
    "-p",
    default=[Path.cwd()],
    type=Path,
    multiple=True,
    metavar="PATH",
    help="Path to source root directory (default is '.').",
)
@click.option(
    "--ignore-files",
    type=str,
    default=None,
    metavar="STR",
    help="Ignore paths matching the given pattern.",
)
@click.option(
    "--ignore-keywords",
    type=str,
    default=None,
    metavar="STR",
    help="Ignore keywords matching the given pattern.",
)
def scan(
    language: str, source_path: List[Path], ignore_files: str, ignore_keywords: str
):
    language = Language.from_str(language)
    tree = SourceTree(source_path, language, ignore_files, ignore_keywords)
    api_evd = tree.get_api_evidence()
    print(json.dumps(api_evd, cls=EvidenceEncoder, indent=4))


@cli.command("build", help="Build a new library API definition.")
@click.option(
    "--language",
    "-l",
    required=True,
    metavar="STR",
    type=str,
    help="Source code language.",
)
@click.option(
    "--version",
    "-v",
    type=int,
    required=True,
    metavar="INT",
    # This should perhaps denote the version of the parsed library instead.
    help="Version of the API definition.",
)
@click.option(
    "--library-name",
    "-n",
    type=str,
    required=True,
    metavar="STR",
    help="Name of the parsed library.",
)
@click.option(
    "--library-path",
    "-p",
    default=[Path.cwd()],
    type=Path,
    metavar="PATH",
    multiple=True,
    help="Path to library root directory (default is '.').",
)
@click.option(
    "--library-prefix",
    type=str,
    default="",
    metavar="STR",
    help="a prefix which is added to all module names",
)
@click.option(
    "--ignore-files",
    type=str,
    default=None,
    metavar="STR",
    help="Ignore paths matching the given pattern.",
)
@click.option(
    "--ignore-keywords",
    type=str,
    default=None,
    metavar="STR",
    help="ignore keywords matching the given pattern.",
)
def build(
    language: str,
    version: int,
    library_name: str,
    library_path: List[Path],
    library_prefix: str,
    ignore_files: str,
    ignore_keywords: str,
):
    language = Language.from_str(language)
    tree = SourceTree(
        library_path,
        language,
        ignore_files,
        ignore_keywords,
    )
    api_def = tree.get_api_definition(library_name, library_prefix, version)
    print(toml.dumps(api_def, encoder=KeywordEncoder()))


if __name__ == "__main__":
    cli()
