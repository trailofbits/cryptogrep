"""
Built-in language plugins. Each subpackage is one plugin; see
`cryptogrep.plugin.LanguagePlugin` for what a plugin package contains.
"""

from __future__ import annotations

import importlib
import pkgutil

from ..plugin import LanguagePlugin


def available_languages() -> list[str]:
    return sorted(
        module.name for module in pkgutil.iter_modules(__path__) if module.ispkg
    )


def load_plugin(name: str) -> LanguagePlugin:
    if name not in available_languages():
        raise ValueError(f"unsupported language: {name}")
    module = importlib.import_module(f"{__name__}.{name}")
    cls: object = getattr(module, "Plugin", None)
    if not (isinstance(cls, type) and issubclass(cls, LanguagePlugin)):
        raise TypeError(f"{module.__name__}.Plugin must be a LanguagePlugin subclass")
    return cls()
