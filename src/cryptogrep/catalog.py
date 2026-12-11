from __future__ import annotations

import json
import re
from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NotRequired, TypedDict

from .classification import (
    CatalogError,
    Classification,
    Columns,
    Rules,
    check_rules,
    columns,
)
from .model import Symbol
from .registry import Registry, default_registry
from .validate import ValidationError, read_json, validate

__all__ = ["Catalog", "CatalogError", "Hit", "ModuleEntry", "dump_catalog"]

FORMAT_VERSION = 3
CLASSIFICATION_SUFFIX = ".classification.json"


class ModuleEntry(TypedDict):
    """
    A module in a catalog: the version of the library it describes, the
    commit of the library's Git checkout if there was one, its symbols and,
    optionally, alternative paths.
    """

    version: str
    commit: NotRequired[str]
    symbols: list[str]
    paths: NotRequired[list[str]]


@dataclass(frozen=True)
class Hit:
    """
    A catalog symbol that a usage site names. `classification` is as a
    finding reports it (`Classification.as_found`), or None if no
    classification file covers the symbol.
    """

    library: str
    module: str
    symbol: str
    classification: Classification | None
    columns: Columns


# The module of a library: (library, module).
ModuleKey = tuple[str, str]


class Catalog:
    """
    An index of library symbols for one language, loaded from JSON files. A
    catalog (`<library>.json`, written by `cryptogrep build`) declares the
    symbols of a library's modules:

        {"library": "OpenSSL", "version": 3, "modules": {
            "openssl/evp.h": {"version": "3.4.0", "symbols": ["EVP_rc4"]}}}

    A classification file (`<library>.classification.json`, curated) says
    what the symbols are and do, by module default, prefix or exact symbol:

        {"library": "OpenSSL", "version": 3, "modules": {
            "openssl/evp.h": {"symbols": {"EVP_rc4": {"algorithm": "RC4"}}}}}

    A classification file can only classify modules that the catalogs added
    before it declare.
    """

    def __init__(
        self,
        registry: Registry | None = None,
        ignore_algorithms: re.Pattern[str] | None = None,
    ) -> None:
        self._registry = registry or default_registry()
        self._ignore_algorithms = ignore_algorithms
        self._libraries: set[str] = set()
        self._symbols: dict[ModuleKey, set[str]] = defaultdict(set)
        self._index: dict[tuple[str, str], dict[ModuleKey, None]] = defaultdict(dict)
        self._rules: dict[ModuleKey, Rules] = {}
        # Which file classified each (module, rule), to reject a second one.
        self._owners: dict[tuple[ModuleKey, str], str] = {}
        self._hits: dict[tuple[ModuleKey, str], Hit] = {}

    def add_dirs(self, directories: Iterable[Path]) -> None:
        """
        Adds the catalogs (`*.json`) of every directory in order, then their
        classification files (`*.classification.json`) in the same order, so
        that a classification file covers symbols that catalogs in later
        directories add. Missing directories are ignored.
        """
        existing = [directory for directory in directories if directory.is_dir()]
        for directory in existing:
            for path in sorted(directory.glob("*.json")):
                if not path.name.endswith(CLASSIFICATION_SUFFIX):
                    self.add_symbols_file(path)
        for directory in existing:
            for path in sorted(directory.glob(f"*{CLASSIFICATION_SUFFIX}")):
                self.add_classification_file(path)

    def add_symbols_file(self, path: Path) -> None:
        self.add_symbols(_read(path), f"'{path}'")

    def add_classification_file(self, path: Path) -> None:
        self.add_classification(_read(path), f"'{path}'")

    def add_symbols(self, data: object, source: str) -> None:
        """
        Adds a parsed catalog. Raises `CatalogError` if it is invalid, with a
        message that starts with `source` (for a file, its quoted path).
        """
        _validate("catalog", data, source)
        assert isinstance(data, dict)
        library = data["library"]
        for module, entry in data["modules"].items():
            _check_types(entry, source, module)
        for module, entry in data["modules"].items():
            key = (library, module)
            self._symbols[key].update(entry["symbols"])
            for path in entry.get("paths", [module]):
                for name in entry["symbols"]:
                    self._index[(path, name)][key] = None
        self._libraries.add(library)
        self._hits.clear()

    def add_classification(self, data: object, source: str) -> None:
        """
        Adds a parsed classification file. Raises `CatalogError` if it is
        invalid, with a message that starts with `source`.
        """
        _validate("classification", data, source)
        assert isinstance(data, dict)
        library = data["library"]
        if library not in self._libraries:
            raise CatalogError(f"{source}: no catalog for library '{library}'")
        modules: dict[str, Any] = data["modules"]
        for module, entry in modules.items():
            key = (library, module)
            if key not in self._symbols:
                raise CatalogError(
                    f"{source}: modules.{module}: no catalog declares this module "
                    f"for library '{library}'"
                )
            check_rules(
                entry, frozenset(self._symbols[key]), self._registry, source, module
            )
            for rule in _rule_names(entry):
                other = self._owners.get((key, rule))
                if other is not None:
                    raise CatalogError(
                        f"{source}: modules.{module}.{rule}: also classified in {other}"
                    )
        for module, entry in modules.items():
            key = (library, module)
            for rule in _rule_names(entry):
                self._owners[(key, rule)] = source
            self._rules[key] = _merge(self._rules.get(key), Rules.from_data(entry))
        self._hits.clear()

    def lookup(self, symbol: Symbol) -> list[Hit]:
        """
        Returns one hit per library module that declares `symbol` under one
        of its module paths, leaving out those whose algorithm column matches
        `ignore_algorithms`.
        """
        keys: dict[ModuleKey, None] = {}
        for module_path in sorted(symbol.modules):
            keys.update(self._index.get((module_path, symbol.name), {}))
        hits = [self._hit(key, symbol.name) for key in keys]
        ignore = self._ignore_algorithms
        return [h for h in hits if not (ignore and ignore.search(h.columns.algorithm))]

    def _hit(self, key: ModuleKey, name: str) -> Hit:
        hit = self._hits.get((key, name))
        if hit is None:
            rules = self._rules.get(key)
            classification = rules.resolve(name) if rules else None
            if classification is not None:
                classification = classification.as_found()
            hit = Hit(
                library=key[0],
                module=key[1],
                symbol=name,
                classification=classification,
                columns=columns(classification, self._registry),
            )
            self._hits[(key, name)] = hit
        return hit


def _read(path: Path) -> object:
    try:
        return read_json(path)
    except ValidationError as e:
        raise CatalogError(str(e)) from e


def _validate(schema_name: str, data: object, source: str) -> None:
    try:
        validate(schema_name, data, source)
    except ValidationError as e:
        raise CatalogError(str(e)) from e


def _check_types(entry: Mapping[str, Any], source: str, module: str) -> None:
    """
    Checks that the types and the functions with result types are symbols of
    the module. Fields need not be: a field that is not a symbol has a type,
    for following chains such as `cert.PublicKey.N`, but is not reported.
    """
    symbols = set(entry["symbols"])
    for table in ("types", "returns"):
        for name in entry.get(table, {}):
            if name not in symbols:
                raise CatalogError(
                    f"{source}: modules.{module}.{table}.{name}: "
                    "not a symbol of this module"
                )


def _rule_names(entry: Mapping[str, Any]) -> list[str]:
    """The rules of a module entry as in messages: `default`, `prefixes.<p>`, …"""
    names = ["default"] if "default" in entry else []
    for kind in ("prefixes", "symbols"):
        names += [f"{kind}.{name}" for name in entry.get(kind, {})]
    return names


def _merge(rules: Rules | None, more: Rules) -> Rules:
    """Rules from two files, which classify different rules of a module."""
    if rules is None:
        return more
    return Rules(
        default=more.default if more.default is not None else rules.default,
        prefixes=rules.prefixes | more.prefixes,
        symbols=rules.symbols | more.symbols,
    )


def dump_catalog(library: str, modules: Mapping[str, ModuleEntry]) -> str:
    """
    Serializes a catalog in the format read by `Catalog`, sorted so that
    regenerated files diff cleanly.
    """
    data = {
        "library": library,
        "version": FORMAT_VERSION,
        "modules": {
            module: {
                "version": entry["version"],
                **({"commit": entry["commit"]} if "commit" in entry else {}),
                **({"paths": list(entry["paths"])} if "paths" in entry else {}),
                "symbols": sorted(set(entry["symbols"])),
            }
            for module, entry in sorted(modules.items())
        },
    }
    return json.dumps(data, indent=4, ensure_ascii=False) + "\n"
