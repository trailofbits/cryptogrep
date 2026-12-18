"""
Prints one catalog made of the modules of several catalogs of one library,
e.g. a repository's nested Go modules built with their own versions:
`uv run scripts/catalogs/merge.py LIBRARY FILE...`. The catalogs must all be
of LIBRARY and must not share a module.

With `--union LIBRARY NEWEST... OLDEST`, the catalogs are releases of the
library, newest first, and may share modules: a shared module gets every
name of every release, each name's types, results, parameters and values
from the newest release that has the name, the paths of all of them, and
the versions of the releases that have it, newest first (`4.3.0, 3.6.8`),
without a commit. A module of one release keeps its version and commit.
"""

import json
import sys
from typing import Any

from cryptogrep.catalog import ArgumentReturns, ModuleEntry, dump_catalog
from cryptogrep.model import TypeRef
from cryptogrep.validate import validate


def ref(data: dict[str, str]) -> TypeRef:
    return TypeRef(data["module"], data["name"])


def optional_ref(data: dict[str, str] | None) -> TypeRef | None:
    return None if data is None else ref(data)


def module_entry(data: dict[str, Any]) -> ModuleEntry:
    """A module of a catalog file as `dump_catalog` takes it."""
    entry: ModuleEntry = {"version": data["version"], "symbols": data["symbols"]}
    if "commit" in data:
        entry["commit"] = data["commit"]
    if "paths" in data:
        entry["paths"] = data["paths"]
    if "types" in data:
        entry["types"] = {
            name: [ref(base) for base in bases] for name, bases in data["types"].items()
        }
    if "returns" in data:
        entry["returns"] = {
            name: [optional_ref(result) for result in results]
            for name, results in data["returns"].items()
        }
    if "fields" in data:
        entry["fields"] = {n: optional_ref(t) for n, t in data["fields"].items()}
    if "parameters" in data:
        entry["parameters"] = data["parameters"]
    if "parameter_types" in data:
        entry["parameter_types"] = {
            name: {int(position): ref(t) for position, t in types.items()}
            for name, types in data["parameter_types"].items()
        }
    if "argument_returns" in data:
        entry["argument_returns"] = {
            name: ArgumentReturns(
                argument=table["argument"],
                **{
                    kind: {
                        value: [optional_ref(r) for r in results]
                        for value, results in table[kind].items()
                    }
                    for kind in ("strings", "integers", "constants")
                    if kind in table
                },
                **({"named_type": True} if table.get("named_type") else {}),
            )
            for name, table in data["argument_returns"].items()
        }
    if "values" in data:
        entry["values"] = data["values"]
    if "varargs" in data:
        entry["varargs"] = data["varargs"]
    return entry


# The facts a module entry gives by name.
FACTS = (
    "types",
    "returns",
    "fields",
    "parameters",
    "parameter_types",
    "argument_returns",
    "values",
    "varargs",
)


def union(module: str, releases: list[dict[str, Any]]) -> dict[str, Any]:
    """The entries of `module` in several releases, newest first, as one."""
    if len(releases) == 1:
        return releases[0]
    merged: dict[str, Any] = {
        "version": ", ".join(entry["version"] for entry in releases),
        "symbols": [],
    }
    paths: set[str] = set()
    seen: set[str] = set()
    for entry in releases:
        paths.update(entry.get("paths", ()))
        names = set(entry["symbols"]).union(*(entry.get(f, {}) for f in FACTS))
        for name in sorted(names - seen):
            if name in entry["symbols"]:
                merged["symbols"].append(name)
            for fact in FACTS:
                if name in entry.get(fact, {}):
                    merged.setdefault(fact, {})[name] = entry[fact][name]
        seen |= names
    if paths:
        merged["paths"] = sorted(paths | {module})
    return merged


def main(arguments: list[str]) -> None:
    releases = arguments[:1] == ["--union"]
    library, *paths = arguments[1:] if releases else arguments
    found: dict[str, list[dict[str, Any]]] = {}
    for path in paths:
        with open(path, encoding="utf-8") as file:
            catalog = json.load(file)
        validate("catalog", catalog, f"'{path}'")
        if catalog["library"] != library:
            raise ValueError(path)
        for module, data in catalog["modules"].items():
            if module in found and not releases:
                raise ValueError(module)
            found.setdefault(module, []).append(data)
    modules = {
        module: module_entry(union(module, entries))
        for module, entries in found.items()
    }
    print(dump_catalog(library, modules), end="")


if __name__ == "__main__":
    main(sys.argv[1:])
