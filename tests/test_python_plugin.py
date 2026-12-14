from pathlib import Path
from typing import Any

import pytest

from cryptogrep.catalog import Catalog
from cryptogrep.languages import available_languages, load_plugin
from cryptogrep.languages.python import walker
from cryptogrep.model import LocalOrigin, SourceFile
from cryptogrep.scanner import create_scanner

HASHES = "cryptography.hazmat.primitives.hashes"
PY: dict[str, Any] = {
    "library": "lib",
    "version": 3,
    "modules": {
        "hashlib": {"version": "1", "symbols": ["md5", "sha256"]},
        "ssl": {"version": "1", "symbols": ["create_default_context"]},
        HASHES: {
            "version": "1",
            "symbols": ["SHA256"],
            "types": {"SHA256": []},
        },
    },
}

Site = tuple[str, str, list[str]]


def scan(tmp_path: Path, code: str, catalog: dict[str, Any] = PY) -> list[Site]:
    source = tmp_path / "main.py"
    source.write_text(code)
    loaded = Catalog()
    loaded.add_symbols(catalog, "test")
    result = load_plugin("python").scan_file(SourceFile(source, LocalOrigin()), loaded)
    return [
        (site.text, site.target.name, sorted(site.target.modules))
        for site in result.sites
    ]


def test_import_module(tmp_path: Path) -> None:
    assert scan(tmp_path, "import hashlib\nhashlib.sha256()\n") == [
        ("hashlib.sha256", "sha256", ["hashlib"])
    ]


def test_import_dotted_walks_submodules(tmp_path: Path) -> None:
    code = f"import {HASHES}\n{HASHES}.SHA256()\n{HASHES}.missing()\n"
    assert scan(tmp_path, code) == [(f"{HASHES}.SHA256", "SHA256", [HASHES])]


def test_import_as(tmp_path: Path) -> None:
    code = f"import {HASHES} as h, hashlib as hl\nh.SHA256\nhl.md5()\n"
    assert scan(tmp_path, code) == [
        ("h.SHA256", "SHA256", [HASHES]),
        ("hl.md5", "md5", ["hashlib"]),
    ]


def test_from_import_symbol_and_alias(tmp_path: Path) -> None:
    code = "from hashlib import sha256 as s, md5\ns()\nmd5\nsha256\n"
    assert scan(tmp_path, code) == [
        ("s", "sha256", ["hashlib"]),
        ("md5", "md5", ["hashlib"]),
    ]


def test_from_import_submodule(tmp_path: Path) -> None:
    code = (
        "from cryptography.hazmat.primitives import hashes\n"
        "from cryptography.hazmat import primitives\n"
        "hashes.SHA256()\n"
        "primitives.hashes.SHA256()\n"
    )
    assert scan(tmp_path, code) == [
        ("hashes.SHA256", "SHA256", [HASHES]),
        ("primitives.hashes.SHA256", "SHA256", [HASHES]),
    ]


def test_star_import(tmp_path: Path) -> None:
    code = (
        "from ssl import *\n"
        "create_default_context()\n"
        "not_in_catalog()\n"
        "create_default_context = None\n"
    )
    assert scan(tmp_path, code) == [
        ("create_default_context", "create_default_context", ["ssl"])
    ]


def test_relative_imports_shadow(tmp_path: Path) -> None:
    code = (
        "import hashlib\n"
        "from . import hashlib\n"
        "hashlib.md5()\n"
        "from .m import sha256\n"
        "sha256()\n"
    )
    assert scan(tmp_path, code) == []


def test_import_inside_function_is_local(tmp_path: Path) -> None:
    code = (
        "def f():\n    import hashlib\n    hashlib.md5()\ndef g():\n    hashlib.md5()\n"
    )
    assert scan(tmp_path, code) == [("hashlib.md5", "md5", ["hashlib"])]


def test_dynamic_imports(tmp_path: Path) -> None:
    code = (
        "import importlib\n"
        "import hashlib\n"
        "from importlib import import_module\n"
        'h = importlib.import_module("hashlib")\n'
        "h.md5()\n"
        'm = __import__("hashlib")\n'
        "m.md5()\n"
        'getattr(hashlib, "md5")()\n'
        'getattr(hashlib, "missing")()\n'
        "n = importlib.import_module(name)\n"
        "n.md5()\n"
        'p = import_module("ssl")\n'
        "p.create_default_context()\n"
        f'q = __import__("{HASHES}")\n'
        "q.SHA256()\n"
        "q.hazmat.primitives.hashes.SHA256()\n"
    )
    assert scan(tmp_path, code) == [
        ("h.md5", "md5", ["hashlib"]),
        ("m.md5", "md5", ["hashlib"]),
        ('getattr(hashlib, "md5")', "md5", ["hashlib"]),
        ("p.create_default_context", "create_default_context", ["ssl"]),
        ("q.hazmat.primitives.hashes.SHA256", "SHA256", [HASHES]),
    ]


def test_builtins_are_recognised_by_binding(tmp_path: Path) -> None:
    code = 'import hashlib\ndef getattr(x, y): pass\ngetattr(hashlib, "md5")()\n'
    assert scan(tmp_path, code) == []


def test_function_alias(tmp_path: Path) -> None:
    code = "import hashlib\nsha = hashlib.sha256\nsha()\n"
    assert scan(tmp_path, code) == [
        ("hashlib.sha256", "sha256", ["hashlib"]),
        ("sha", "sha256", ["hashlib"]),
    ]


def test_imports_are_not_sites(tmp_path: Path) -> None:
    code = f"from hashlib import md5\nimport hashlib\nfrom {HASHES} import SHA256\n"
    assert scan(tmp_path, code) == []


def test_files_without_imports_are_not_walked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(*args: object) -> None:
        raise AssertionError("walked")

    monkeypatch.setattr(walker.Walker, "__init__", fail)
    assert scan(tmp_path, "hashlib.md5()\n") == []


def test_python_files_are_found(tmp_path: Path) -> None:
    assert "python" in available_languages()
    for name in ("a.py", "b.pyi", "c.pyw"):
        (tmp_path / name).write_text("import hashlib\nhashlib.md5()\n")
    (tmp_path / "d.txt").write_text("import hashlib\nhashlib.md5()\n")
    scanner = create_scanner(["python"])
    files = {path.name for _, path, _ in scanner.walk([tmp_path], print)}
    assert files == {"a.py", "b.pyi", "c.pyw"}


def test_classes_that_only_qualify_a_member_are_not_reported(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text(
        "from cryptography.hazmat.primitives import hpke\n"
        "from cryptography.x509.oid import SignatureAlgorithmOID\n"
        "kem = hpke.KEM.X25519\n"
        "oid = SignatureAlgorithmOID.RSA_WITH_SHA1\n"
    )
    result = create_scanner(["python"]).scan([tmp_path])
    assert [(f.text, f.symbol) for f in result.findings] == [
        ("hpke.KEM.X25519", "KEM.X25519"),
        ("SignatureAlgorithmOID.RSA_WITH_SHA1", "SignatureAlgorithmOID.RSA_WITH_SHA1"),
    ]
