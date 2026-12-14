"""
The C names of Apple's Security and CommonCrypto APIs, read from their
Swift symbol graphs: each Swift name that the Swift importer made from a C
declaration carries the C declaration's USR (`c:@F@SecKeyCreateRandomKey`,
`c:@kSecKeyAlgorithmRSASignatureRaw` for `SecKeyAlgorithm.rsaSignatureRaw`).

    uv run scripts/catalogs/apple_c.py names GRAPHS [SWIFT_CATALOG...]
    uv run scripts/catalogs/apple_c.py catalog GRAPHS SWIFT_CATALOG MODULE PATHS \
        [--c-only FILE]
    uv run scripts/catalogs/apple_c.py classification NAMES SWIFT_CLASSIFICATION \
        MODULE [--c-only FILE]

`names` prints `swift-module<TAB>swift-name<TAB>c-name` for every symbol of
the graphs under GRAPHS that comes from C (and that one of the Swift
catalogs lists, if any are given). `catalog` prints the C catalog
of the library of SWIFT_CATALOG: one module MODULE (`Security/Security.h`)
whose symbols are the C names of the Swift catalog's names, its C types
(`SecKeyRef`) as types, and whose paths are the lines of the file PATHS
(the headers that make it visible). `classification` prints the C
classification of a Swift classification file through the NAMES table:
each Swift rule under the C name of its symbol, so that both say the same.

With `--c-only`, both add the names that only C has (APIs deprecated
before Swift, such as `SSLSetEnableCertVerify`, and the zero value of an
options type, `kSecPaddingNone`), with their hand-written rules and table
entries, from FILE (scripts/catalogs/apple-c-only.json).
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from cryptogrep.catalog import ModuleEntry, dump_catalog

TYPE_KINDS = frozenset({"swift.struct", "swift.class", "swift.enum"})
# The names only C has, by Swift module: `symbols` (name -> rule) and
# `tables` (table -> constant -> facts).
COnly = dict[str, dict[str, Any]]


def graph_names(graphs: Path) -> Iterator[tuple[str, str, str, str]]:
    """(Swift module, Swift name, C name, kind) of each symbol from C."""
    for path in sorted(graphs.rglob("*.symbols.json")):
        data = json.loads(path.read_text("utf-8"))
        module = data["module"]["name"]
        for symbol in data["symbols"]:
            usr = symbol["identifier"]["precise"]
            kind = symbol["kind"]["identifier"]
            # Objective-C protocols (`c:objc(pl)OS_sec_trust`) have no C name.
            if (
                not usr.startswith("c:")
                or usr.startswith("c:objc(")
                or kind in ("swift.init", "swift.func.op")
            ):
                continue
            components = symbol["pathComponents"]
            name = ".".join([*components[:-1], components[-1].split("(")[0]])
            yield module, name, usr.rsplit("@", 1)[-1], kind


def names(graphs: Path, catalogs: list[dict[str, Any]]) -> list[tuple[str, str, str]]:
    """
    The C name of each Swift name from C that one of `catalogs` lists (all
    without catalogs), sorted, the first one seen kept.
    """
    listed = {
        (module, name)
        for catalog in catalogs
        for module, entry in catalog["modules"].items()
        for name in entry["symbols"]
    }
    found: dict[tuple[str, str], str] = {}
    for module, name, c_name, _ in graph_names(graphs):
        if not catalogs or (module, name) in listed:
            found.setdefault((module, name), c_name)
    return sorted((m, n, c) for (m, n), c in found.items())


def catalog(
    graphs: Path,
    swift: dict[str, Any],
    module: str,
    paths: list[str],
    c_only: COnly | None = None,
) -> str:
    [(swift_module, entry)] = swift["modules"].items()
    listed = set(entry["symbols"])
    symbols: set[str] = set()
    types: set[str] = set()
    for graph_module, name, c_name, kind in graph_names(graphs):
        if graph_module != swift_module or name not in listed:
            continue
        symbols.add(c_name)
        if kind in TYPE_KINDS and "." not in name:
            types.add(c_name)
    symbols |= set((c_only or {}).get(swift_module, {}).get("symbols", {}))
    result = ModuleEntry(
        version=entry["version"],
        symbols=sorted(symbols),
        paths=sorted(set(paths) | {module}),
        types={name: [] for name in sorted(types)},
    )
    return dump_catalog(swift["library"], {module: result})


def classification(
    table: list[tuple[str, str, str]],
    swift: dict[str, Any],
    module: str,
    c_only: COnly | None = None,
) -> dict[str, Any]:
    """
    A Swift classification file as the C catalog's: the rule that
    classifies each Swift name from C (its own, or its longest prefix's)
    under its C name, so that both always say the same.
    """
    [(swift_module, entry)] = swift["modules"].items()
    prefixes: dict[str, Any] = entry.get("prefixes", {})
    exact: dict[str, Any] = entry.get("symbols", {})
    symbols: dict[str, Any] = {}
    for table_module, name, c_name in table:
        if table_module != swift_module:
            continue
        rule = exact.get(name)
        if rule is None:
            matching = [p for p in prefixes if name.startswith(p)]
            if matching:
                rule = prefixes[max(matching, key=len)]
        if rule is not None:
            symbols.setdefault(c_name, rule)
    only = (c_only or {}).get(swift_module, {})
    symbols.update(only.get("symbols", {}))
    rules: dict[str, Any] = {"version": entry["version"]}
    if "default" in entry:
        rules["default"] = entry["default"]
    rules["symbols"] = dict(sorted(symbols.items()))
    c_names = {name: c for m, name, c in table if m == swift_module}
    result: dict[str, Any] = {"library": swift["library"], "version": swift["version"]}
    if "tables" in swift:
        tables = _c_tables(swift["tables"], c_names)
        for name, entries in only.get("tables", {}).items():
            _constants(tables[name]).update(entries)
        result["tables"] = tables
    result["modules"] = {module: rules}
    return result


def _c_tables(tables: dict[str, Any], c_names: dict[str, str]) -> dict[str, Any]:
    """Value tables with the constants they list under their C names."""

    def convert(value: object) -> object:
        if isinstance(value, dict):
            return {
                key: (
                    {c_names.get(n, n): convert(v) for n, v in inner.items()}
                    if key == "constants" and isinstance(inner, dict)
                    else convert(inner)
                )
                for key, inner in value.items()
            }
        if isinstance(value, list):
            return [convert(item) for item in value]
        return value

    return {name: convert(table) for name, table in tables.items()}


def _constants(table: dict[str, Any]) -> dict[str, Any]:
    """The constants of a value table, also of its set of flags."""
    if "flags" in table:
        return _constants(table["flags"])
    return table.setdefault("constants", {})


def read_names(path: Path) -> list[tuple[str, str, str]]:
    rows: list[tuple[str, str, str]] = []
    for line in path.read_text("utf-8").splitlines():
        module, name, c_name = line.split("\t")
        rows.append((module, name, c_name))
    return rows


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    listing = commands.add_parser("names")
    listing.add_argument("graphs", type=Path)
    listing.add_argument("catalogs", type=Path, nargs="*")
    building = commands.add_parser("catalog")
    building.add_argument("graphs", type=Path)
    building.add_argument("swift", type=Path)
    building.add_argument("module")
    building.add_argument("paths", type=Path)
    building.add_argument("--c-only", type=Path)
    copying = commands.add_parser("classification")
    copying.add_argument("names", type=Path)
    copying.add_argument("swift", type=Path)
    copying.add_argument("module")
    copying.add_argument("--c-only", type=Path)
    arguments = parser.parse_args()
    c_only = None
    if getattr(arguments, "c_only", None) is not None:
        c_only = json.loads(arguments.c_only.read_text("utf-8"))
    if arguments.command == "names":
        catalogs = [json.loads(p.read_text("utf-8")) for p in arguments.catalogs]
        for row in names(arguments.graphs, catalogs):
            sys.stdout.write("\t".join(row) + "\n")
    elif arguments.command == "catalog":
        swift = json.loads(arguments.swift.read_text("utf-8"))
        lines = arguments.paths.read_text("utf-8").splitlines()
        paths = [line.strip() for line in lines if line.strip()]
        sys.stdout.write(
            catalog(arguments.graphs, swift, arguments.module, paths, c_only)
        )
    else:
        swift = json.loads(arguments.swift.read_text("utf-8"))
        table = read_names(arguments.names)
        result = classification(table, swift, arguments.module, c_only)
        sys.stdout.write(json.dumps(result, indent=4, ensure_ascii=False) + "\n")


if __name__ == "__main__":
    main()
