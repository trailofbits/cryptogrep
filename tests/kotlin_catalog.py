"""Scanning helpers for the Kotlin plugin tests, with the synthetic Java catalog."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from java_catalog import JCA, Site, catalog

from cryptogrep.languages import load_plugin
from cryptogrep.model import FileScan, LocalOrigin, SourceFile, UsageSite

JCA_IMPORTS = (
    "import javax.crypto.*\nimport javax.crypto.spec.*\nimport java.security.*"
)


def scan_kotlin(
    tmp_path: Path,
    code: str,
    data: dict[str, Any] = JCA,
    name: str = "A.kt",
) -> FileScan:
    source = tmp_path / name
    source.parent.mkdir(parents=True, exist_ok=True)
    source.write_text(code)
    plugin = load_plugin("kotlin")
    plugin.start_scan()
    return plugin.scan_file(SourceFile(source, LocalOrigin()), catalog(data))


def sites_of(tmp_path: Path, code: str, data: dict[str, Any] = JCA) -> list[Site]:
    """The sites of `code` in walk order: text, symbol and its modules."""
    return [
        (site.text, site.target.name, sorted(site.target.modules))
        for site in scan_kotlin(tmp_path, code, data).sites
    ]


def scanned_sites(
    tmp_path: Path, code: str, data: dict[str, Any] = JCA
) -> list[UsageSite]:
    return scan_kotlin(tmp_path, code, data).sites


def in_function(body: str, imports: str = JCA_IMPORTS) -> str:
    """Kotlin code with `body` in a function."""
    return f"{imports}\nfun f(o: Any, d: ByteArray) {{\n{body}\n}}\n"


def names(
    tmp_path: Path, body: str, imports: str = JCA_IMPORTS, data: dict[str, Any] = JCA
) -> list[str]:
    """The symbols of the sites of `body` in a function, in walk order."""
    code = in_function(body, imports)
    return [name for _, name, _ in sites_of(tmp_path, code, data)]
