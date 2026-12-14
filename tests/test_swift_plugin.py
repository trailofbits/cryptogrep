from pathlib import Path

from cryptogrep.languages import available_languages, load_plugin
from cryptogrep.scanner import create_scanner


def test_swift_is_available() -> None:
    assert "swift" in available_languages()
    plugin = load_plugin("swift")
    assert (plugin.name, plugin.extensions, plugin.separator) == (
        "swift",
        {"swift"},
        ".",
    )


def test_swift_files_are_found(tmp_path: Path) -> None:
    (tmp_path / "A.swift").write_text("import CryptoKit\n")
    (tmp_path / "B.kt").write_text("")
    scanner = create_scanner(["swift"])
    assert [path.name for _, path, _ in scanner.walk([tmp_path])] == ["A.swift"]
