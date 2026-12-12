import json
from pathlib import Path

from javascript_catalog import CRYPTO, NODE, C, sites_of

from cryptogrep.languages import available_languages, load_plugin
from cryptogrep.scanner import create_scanner


def test_javascript_is_available() -> None:
    assert "javascript" in available_languages()
    plugin = load_plugin("javascript")
    assert plugin.name == "javascript"
    assert plugin.separator == "."
    assert plugin.extensions == {"js", "mjs", "cjs", "jsx", "ts", "mts", "cts", "tsx"}


def test_grammar_per_extension() -> None:
    plugin = load_plugin("javascript")
    grammars = {
        extension: plugin.grammar_of(Path(f"a.{extension}"))
        for extension in plugin.extensions
    }
    assert grammars == {
        "js": "javascript",
        "mjs": "javascript",
        "cjs": "javascript",
        "jsx": "javascript",
        "ts": "typescript",
        "mts": "typescript",
        "cts": "typescript",
        "tsx": "tsx",
    }


def test_jsx_in_js_and_tsx(tmp_path: Path) -> None:
    code = (
        'import { createHash } from "crypto";\n'
        'export const A = () => <div id={createHash("md5").digest("hex")} />;\n'
    )
    expected = [
        ("createHash", "createHash", C),
        ('createHash("md5").digest', "Hash.digest", CRYPTO),
    ]
    assert sites_of(tmp_path, code, name="a.jsx") == expected
    assert sites_of(tmp_path, code, name="a.tsx") == expected


def test_declaration_files_are_not_scanned(tmp_path: Path) -> None:
    code = (
        'import { KeyObject } from "crypto";\ndeclare function f(k: KeyObject): void;\n'
    )
    for name in ("x.d.ts", "x.d.mts", "x.d.cts"):
        assert sites_of(tmp_path, code, name=name) == []
    assert sites_of(tmp_path, code, name="x.ts") == [("KeyObject", "KeyObject", C)]


def test_javascript_files_are_found(tmp_path: Path) -> None:
    catalogs = tmp_path / "catalogs" / "javascript"
    catalogs.mkdir(parents=True)
    (catalogs / "node.json").write_text(json.dumps(NODE), encoding="utf-8")
    code = 'require("crypto").createHash("md5");\n'
    source = tmp_path / "src"
    source.mkdir()
    extensions = ["js", "mjs", "cjs", "jsx", "ts", "mts", "cts", "tsx"]
    for extension in extensions:
        (source / f"a.{extension}").write_text(code, encoding="utf-8")
    (source / "a.d.ts").write_text(code, encoding="utf-8")
    scanner = create_scanner(["javascript"], [tmp_path / "catalogs"])
    findings = scanner.scan([source]).findings
    assert sorted(f.location.path.name for f in findings) == sorted(
        f"a.{extension}" for extension in extensions
    )
    assert {f.symbol for f in findings} == {"createHash"}


def test_flow_annotations_do_not_stop_the_walk(tmp_path: Path) -> None:
    code = (
        "// @flow\n"
        'const crypto = require("crypto");\n'
        "function f(x: string): number { return 1; }\n"
        'crypto.createHash("md5");\n'
    )
    assert sites_of(tmp_path, code, name="a.js") == [
        ("crypto.createHash", "createHash", C)
    ]


def test_deeply_nested_code(tmp_path: Path) -> None:
    depth = 5000
    code = (
        'const c = require("crypto");\n'
        + "f(" * depth
        + 'c.createHash("md5")'
        + ")" * depth
        + ";\n"
    )
    assert sites_of(tmp_path, code, name="a.js") == [("c.createHash", "createHash", C)]
