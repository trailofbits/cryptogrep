"""
Prints a catalog with names dropped or module paths set.

    uv run scripts/catalogs/edit.py drop CATALOG PATTERN...
    uv run scripts/catalogs/edit.py keep CATALOG MODULE...
    uv run scripts/catalogs/edit.py once CATALOG
    uv run scripts/catalogs/edit.py paths CATALOG MODULE FILE
    uv run scripts/catalogs/edit.py prefix-paths CATALOG FROM TO

`drop` leaves out every name whose `<module>.<name>` matches one of the
patterns (fnmatch), with the members of dropped types, and a module whose
names are all dropped; references to a dropped type become unknown.
`keep` leaves out every module but the named ones, in the same way.
`once` drops a name from a module when a module it includes lists the
name too (a name that moved between headers across releases), since one
use would give a finding per module. `paths` sets the paths of MODULE to
the lines of FILE (`-` reads standard input), sorted. `prefix-paths` gives
every module whose name is FROM or starts with `FROM.` the path with FROM
replaced by TO, besides its own paths.

Security's symbol graph on macOS has APIs that are not cryptography
(CDSA, code signing, authorization) and error codes; the Apple recipe
drops them. Swift code sees Security through every SDK module that
imports it, which the recipe lists as the module's paths. Spongy Castle
is Bouncy Castle renamed to `org.spongycastle` for old Android versions;
the Bouncy Castle recipe adds its package names as paths.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import sys
from pathlib import Path
from typing import Any

from cryptogrep.catalog import ArgumentReturns, ModuleEntry, dump_catalog
from cryptogrep.model import TypeRef


def _ref(data: dict[str, str] | None) -> TypeRef | None:
    return None if data is None else TypeRef(data["module"], data["name"])


def _entry(data: dict[str, Any]) -> ModuleEntry:
    """A module of a catalog file, with type references as `TypeRef`s."""
    entry = ModuleEntry(version=data["version"], symbols=list(data["symbols"]))
    if "commit" in data:
        entry["commit"] = data["commit"]
    if "paths" in data:
        entry["paths"] = list(data["paths"])
    if "types" in data:
        entry["types"] = {
            n: [b for b in map(_ref, bs) if b is not None]
            for n, bs in data["types"].items()
        }
    if "returns" in data:
        entry["returns"] = {
            n: [_ref(r) for r in rs] for n, rs in data["returns"].items()
        }
    if "fields" in data:
        entry["fields"] = {
            n: t for n, t in ((n, _ref(t)) for n, t in data["fields"].items()) if t
        }
    if "parameters" in data:
        entry["parameters"] = {n: list(p) for n, p in data["parameters"].items()}
    if "parameter_types" in data:
        entry["parameter_types"] = {
            n: {int(p): t for p, t in ((p, _ref(t)) for p, t in types.items()) if t}
            for n, types in data["parameter_types"].items()
        }
    if "argument_returns" in data:
        entry["argument_returns"] = {
            n: ArgumentReturns(
                argument=table["argument"],
                **{
                    kind: {v: [_ref(r) for r in rs] for v, rs in table[kind].items()}
                    for kind in ("strings", "integers", "constants")
                    if kind in table
                },
                **({"named_type": True} if table.get("named_type") else {}),
            )
            for n, table in data["argument_returns"].items()
        }
    if "values" in data:
        entry["values"] = dict(data["values"])
    if "varargs" in data:
        entry["varargs"] = dict(data["varargs"])
    return entry


def drop(data: dict[str, Any], patterns: list[str]) -> dict[str, ModuleEntry]:
    """
    The modules of `data` without the names that `patterns` match, and
    without the modules that have no names left.
    """
    modules = {m: _entry(e) for m, e in data["modules"].items()}
    dropped: set[tuple[str, str]] = set()
    for module, entry in modules.items():
        matched = [
            name
            for name in entry["symbols"]
            if any(fnmatch.fnmatchcase(f"{module}.{name}", p) for p in patterns)
        ]
        types = [n for n in matched if n in entry.get("types", {})]
        names = set(entry["symbols"]) | set(entry.get("fields", {}))
        gone = set(matched) | {n for n in names for t in types if n.startswith(t + ".")}
        dropped |= {(module, n) for n in gone}
        entry["symbols"] = [n for n in entry["symbols"] if n not in gone]

    def kept(ref: TypeRef | None) -> TypeRef | None:
        if ref is None or (ref.module, ref.name) in dropped:
            return None
        return ref

    for module, entry in modules.items():
        gone = {n for m, n in dropped if m == module}
        if "types" in entry:
            entry["types"] = {
                n: [b for b in bases if kept(b)]
                for n, bases in entry["types"].items()
                if n not in gone
            }
        if "returns" in entry:
            returns = {
                n: [kept(r) for r in results]
                for n, results in entry["returns"].items()
                if n not in gone
            }
            entry["returns"] = {n: r for n, r in returns.items() if any(r)}
        if "fields" in entry:
            entry["fields"] = {
                n: t for n, t in entry["fields"].items() if n not in gone and kept(t)
            }
        if "parameters" in entry:
            entry["parameters"] = {
                n: p for n, p in entry["parameters"].items() if n not in gone
            }
        if "parameter_types" in entry:
            parameter_types = {
                n: {p: t for p, t in types.items() if kept(t)}
                for n, types in entry["parameter_types"].items()
                if n not in gone
            }
            entry["parameter_types"] = {n: t for n, t in parameter_types.items() if t}
        if "argument_returns" in entry:
            entry["argument_returns"] = {
                n: t for n, t in entry["argument_returns"].items() if n not in gone
            }
        if "values" in entry:
            entry["values"] = {
                n: v for n, v in entry["values"].items() if n not in gone
            }
        if "varargs" in entry:
            entry["varargs"] = {
                n: v for n, v in entry["varargs"].items() if n not in gone
            }
    # A module whose names are all dropped is left out.
    return {m: e for m, e in modules.items() if e["symbols"]}


def keep(data: dict[str, Any], kept: list[str]) -> dict[str, ModuleEntry]:
    """The modules of `data` named in `kept`, without the others."""
    others = [f"{m}.*" for m in data["modules"] if m not in kept]
    modules = drop(data, others)
    return {m: e for m, e in modules.items() if m in kept}


def once(data: dict[str, Any]) -> dict[str, ModuleEntry]:
    """
    The modules of `data`, a name left out of every module that includes
    another module listing it: the modules whose names a module's `paths`
    hold include it.
    """
    entries = data["modules"]
    patterns = [
        f"{including}.{name}"
        for module, entry in entries.items()
        for including in entry.get("paths", ())
        if including != module and including in entries
        for name in sorted(set(entry["symbols"]) & set(entries[including]["symbols"]))
    ]
    return (
        drop(data, patterns) if patterns else {m: _entry(e) for m, e in entries.items()}
    )


def prefix_paths(data: dict[str, Any], old: str, new: str) -> dict[str, ModuleEntry]:
    """The modules of `data`, those under the package `old` also under `new`."""
    modules = {m: _entry(e) for m, e in data["modules"].items()}
    for module, entry in modules.items():
        if module == old or module.startswith(old + "."):
            paths = set(entry.get("paths", [module]))
            entry["paths"] = sorted(paths | {new + module[len(old) :]})
    return modules


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    dropping = commands.add_parser("drop")
    dropping.add_argument("catalog", type=Path)
    dropping.add_argument("patterns", nargs="+")
    keeping = commands.add_parser("keep")
    keeping.add_argument("catalog", type=Path)
    keeping.add_argument("modules", nargs="+")
    onlyonce = commands.add_parser("once")
    onlyonce.add_argument("catalog", type=Path)
    setting = commands.add_parser("paths")
    setting.add_argument("catalog", type=Path)
    setting.add_argument("module")
    setting.add_argument("file")
    prefixing = commands.add_parser("prefix-paths")
    prefixing.add_argument("catalog", type=Path)
    prefixing.add_argument("old")
    prefixing.add_argument("new")
    arguments = parser.parse_args()
    data = json.loads(arguments.catalog.read_text("utf-8"))
    if arguments.command == "drop":
        modules = drop(data, arguments.patterns)
    elif arguments.command == "keep":
        modules = keep(data, arguments.modules)
    elif arguments.command == "once":
        modules = once(data)
    elif arguments.command == "prefix-paths":
        modules = prefix_paths(data, arguments.old, arguments.new)
    else:
        modules = {m: _entry(e) for m, e in data["modules"].items()}
        source = sys.stdin if arguments.file == "-" else open(arguments.file)
        with source:
            lines = {line.strip() for line in source if line.strip()}
        modules[arguments.module]["paths"] = sorted(lines)
    sys.stdout.write(dump_catalog(data["library"], modules))


if __name__ == "__main__":
    main()
