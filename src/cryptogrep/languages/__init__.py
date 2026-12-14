"""
Built-in language plugins. Each subpackage is one plugin; see
`cryptogrep.plugin.LanguagePlugin` for what a plugin package contains.
"""

from __future__ import annotations

import importlib
import pkgutil
import tomllib
from pathlib import Path

from ..plugin import LanguagePlugin


def available_languages() -> list[str]:
    return sorted(
        module.name for module in pkgutil.iter_modules(__path__) if module.ispkg
    )


def shared_catalogs() -> dict[str, list[str]]:
    """
    The languages that read the catalogs of other directories than their
    own (`catalogs` in `language.toml`), with those directories. Read from
    the configuration alone, without loading the plugins.
    """
    found: dict[str, list[str]] = {}
    for name in available_languages():
        config = tomllib.loads(
            (Path(__file__).parent / name / "language.toml").read_text("utf-8")
        )
        catalogs = config.get("catalogs", [name])
        if catalogs != [name]:
            found[name] = catalogs
    return found


def load_plugin(name: str) -> LanguagePlugin:
    if name not in available_languages():
        raise ValueError(f"unsupported language: {name}")
    module = importlib.import_module(f"{__name__}.{name}")
    cls: object = getattr(module, "Plugin", None)
    if not (isinstance(cls, type) and issubclass(cls, LanguagePlugin)):
        raise TypeError(f"{module.__name__}.Plugin must be a LanguagePlugin subclass")
    return cls()
