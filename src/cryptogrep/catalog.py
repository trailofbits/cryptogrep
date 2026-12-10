from __future__ import annotations

import json
import re
import tomllib
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from .model import UsageSite

FORMAT_VERSION = 2


class CatalogError(Exception):
    pass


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

    def __init__(self, ignore_api_types: re.Pattern | None = None):
        self._index: dict[tuple[str, str], list[Hit]] = defaultdict(list)
        self._ignore_api_types = ignore_api_types
        self.libraries: list[str] = []

    def add_dir(self, directory: Path) -> None:
        """Adds every `*.toml` file in `directory`. Missing directories are ignored."""
        if directory.is_dir():
            for path in sorted(directory.glob("*.toml")):
                self.add_file(path)

    def add_file(self, path: Path) -> None:
        try:
            data = tomllib.loads(path.read_text(encoding="utf-8"))
        except tomllib.TOMLDecodeError as e:
            raise CatalogError(f"{path}: {e}") from e
        self.add(data, source=str(path))

    def add(self, data: dict, source: str = "<catalog>") -> None:
        library = data.get("library")
        if not isinstance(library, str) or not library:
            raise CatalogError(f"{source}: missing 'library'")
        if data.get("version") != FORMAT_VERSION:
            raise CatalogError(f"{source}: expected 'version = {FORMAT_VERSION}'")
        modules = data.get("modules")
        if not isinstance(modules, dict) or not modules:
            raise CatalogError(f"{source}: missing 'modules'")
        for module, entry in modules.items():
            paths = entry.get("paths", [module])
            if not _is_string_list(paths):
                raise CatalogError(
                    f"{source}: modules.{module}.paths must be a list of strings"
                )
            symbols = entry.get("symbols")
            if not isinstance(symbols, dict) or not symbols:
                raise CatalogError(f"{source}: modules.{module}.symbols is missing")
            for name, api_types in symbols.items():
                if not _is_string_list(api_types):
                    raise CatalogError(
                        f"{source}: modules.{module}.symbols.{name} must be a "
                        "non-empty list of strings"
                    )
                for api_type in api_types:
                    if self._ignore_api_types and self._ignore_api_types.search(
                        api_type
                    ):
                        continue
                    hit = Hit(library, module, api_type)
                    for path in paths:
                        self._index[(path, name)].append(hit)
        self.libraries.append(library)

    def lookup(self, site: UsageSite) -> list[Hit]:
        symbol = site.target
        hits: dict[Hit, None] = {}
        for module_path in sorted(symbol.modules):
            for hit in self._index.get((module_path, symbol.name), ()):
                hits[hit] = None
        return list(hits)


def dump_catalog(library: str, modules: dict[str, dict]) -> str:
    """
    Serializes a catalog in the format read by `Catalog.add`. `modules` maps
    a module key to `{"symbols": {name: [api_type, ...]}}`, optionally with
    `"paths": [...]`. Output is sorted so that regenerated files diff cleanly.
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


def _is_string_list(value) -> bool:
    return (
        isinstance(value, list)
        and len(value) > 0
        and all(isinstance(item, str) for item in value)
    )
