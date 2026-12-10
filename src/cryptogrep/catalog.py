from __future__ import annotations

import json
import re
import tomllib
from collections import defaultdict
from collections.abc import KeysView, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import NotRequired, TypedDict, TypeGuard

from .model import Symbol

FORMAT_VERSION = 2


class CatalogError(Exception):
    pass


class ModuleEntry(TypedDict):
    """A module in a catalog: its symbols and, optionally, alternative paths."""

    symbols: dict[str, list[str]]
    paths: NotRequired[list[str]]


@dataclass(frozen=True)
class Hit:
    library: str
    module: str
    api_type: str


class Catalog:
    """
    An index of library symbols for one language, loaded from TOML files:

        library = "OpenSSL"
        version = 2

        [modules."openssl/evp.h"]
        paths = ["openssl/evp.h"]          # optional, defaults to the key

        [modules."openssl/evp.h".symbols]
        EVP_EncryptInit = ["generic/Crypto"]
    """

    def __init__(self, ignore_api_types: re.Pattern[str] | None = None) -> None:
        self._index: dict[tuple[str, str], list[Hit]] = defaultdict(list)
        self._ignore_api_types = ignore_api_types
        self._libraries: dict[str, None] = {}

    @property
    def libraries(self) -> KeysView[str]:
        """The libraries added so far, in the order they were first added."""
        return self._libraries.keys()

    def add_dir(self, directory: Path) -> None:
        """Adds every `*.toml` file in `directory`. Missing directories are ignored."""
        if directory.is_dir():
            for path in sorted(directory.glob("*.toml")):
                self.add_file(path)

    def add_file(self, path: Path) -> None:
        try:
            data = tomllib.loads(path.read_bytes().decode("utf-8"))
        except OSError as e:
            raise CatalogError(f"'{path}': {e.strerror}") from e
        except UnicodeDecodeError as e:
            raise CatalogError(f"'{path}': not valid UTF-8: {e}") from e
        except tomllib.TOMLDecodeError as e:
            raise CatalogError(f"'{path}': invalid TOML: {e}") from e
        self.add(data, source=f"'{path}'")

    def add(self, data: Mapping[str, object], source: str = "<catalog>") -> None:
        """
        Adds a parsed catalog. Raises `CatalogError` if it is invalid, with a
        message that starts with `source` (for a file, its quoted path).
        """
        _check_keys(data, _TOP_LEVEL_KEYS, "", source)
        if "library" not in data:
            raise CatalogError(f"{source}: missing 'library'")
        library = data["library"]
        if not isinstance(library, str) or not library:
            raise CatalogError(f"{source}: 'library' must be a non-empty string")
        if "version" not in data:
            raise CatalogError(f"{source}: missing 'version'")
        version = data["version"]
        if type(version) is not int or version != FORMAT_VERSION:
            raise CatalogError(f"{source}: 'version' must be {FORMAT_VERSION}")
        if "modules" not in data:
            raise CatalogError(f"{source}: missing 'modules'")
        modules = data["modules"]
        if not isinstance(modules, dict) or not modules:
            raise CatalogError(f"{source}: 'modules' must be a non-empty table")
        for module, entry in modules.items():
            self._add_module(library, module, entry, source)
        self._libraries[library] = None

    def _add_module(
        self, library: str, module: str, entry: object, source: str
    ) -> None:
        key = f"modules.{module}"
        if not isinstance(entry, dict):
            raise CatalogError(f"{source}: {key} must be a table")
        _check_keys(entry, _MODULE_KEYS, f"{key}.", source)
        paths = entry.get("paths", [module])
        if not _is_string_list(paths):
            raise CatalogError(
                f"{source}: {key}.paths must be a non-empty list of strings"
            )
        if "symbols" not in entry:
            raise CatalogError(f"{source}: {key}.symbols is missing")
        symbols = entry["symbols"]
        if not isinstance(symbols, dict) or not symbols:
            raise CatalogError(f"{source}: {key}.symbols must be a non-empty table")
        for name, api_types in symbols.items():
            if not _is_string_list(api_types):
                raise CatalogError(
                    f"{source}: {key}.symbols.{name} must be a non-empty list of "
                    "strings"
                )
            for api_type in api_types:
                if self._ignore_api_types and self._ignore_api_types.search(api_type):
                    continue
                hit = Hit(library, module, api_type)
                for path in paths:
                    self._index[(path, name)].append(hit)

    def lookup(self, symbol: Symbol) -> list[Hit]:
        """Returns the catalog entries for `symbol`, without duplicates."""
        hits: dict[Hit, None] = {}
        for module_path in symbol.modules:
            for hit in self._index.get((module_path, symbol.name), ()):
                hits[hit] = None
        return list(hits)


def dump_catalog(library: str, modules: Mapping[str, ModuleEntry]) -> str:
    """
    Serializes a catalog in the format read by `Catalog.add`. Output is
    sorted so that regenerated files diff cleanly.
    """
    lines = [f"library = {_quote(library)}", f"version = {FORMAT_VERSION}"]
    for module in sorted(modules):
        entry = modules[module]
        lines += ["", f"[modules.{_quote(module)}]"]
        if "paths" in entry:
            paths = ", ".join(_quote(p) for p in entry["paths"])
            lines.append(f"paths = [{paths}]")
        lines += ["", f"[modules.{_quote(module)}.symbols]"]
        for name in sorted(entry["symbols"]):
            api_types = ", ".join(
                _quote(t) for t in sorted(set(entry["symbols"][name]))
            )
            lines.append(f"{_quote(name)} = [{api_types}]")
    return "\n".join(lines) + "\n"


def _quote(value: str) -> str:
    # JSON string escapes are a subset of TOML basic string escapes.
    return json.dumps(value, ensure_ascii=False)


_TOP_LEVEL_KEYS = frozenset({"library", "version", "modules"})
_MODULE_KEYS = frozenset({"paths", "symbols"})


def _check_keys(
    table: Mapping[str, object], allowed: frozenset[str], prefix: str, source: str
) -> None:
    for key in table:
        if key not in allowed:
            raise CatalogError(f"{source}: unknown key '{prefix}{key}'")


def _is_string_list(value: object) -> TypeGuard[list[str]]:
    return (
        isinstance(value, list)
        and len(value) > 0
        and all(isinstance(item, str) for item in value)
    )
