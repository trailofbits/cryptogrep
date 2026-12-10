import io
import tomllib
from pathlib import Path

import pytest

from cryptogrep.build import Classifier, build_catalog
from cryptogrep.languages import load_plugin
from cryptogrep.languages.cpp import header_module
from cryptogrep.model import Definition
from cryptogrep.scanner import create_scanner


@pytest.mark.parametrize(
    "name, api_types",
    [
        ("EVP_aes_256_gcm", ["algorithm/symmetric/block-cipher/AES"]),
        ("EVP_EncryptInit", ["generic/Crypto"]),
        ("tigerbalm", []),
    ],
)
def test_classifier(name: str, api_types: list[str]) -> None:
    assert Classifier().classify(name) == api_types


def test_classifier_ignores_api_types() -> None:
    classifier = Classifier(ignore_api_types="block-cipher")
    assert classifier.classify("EVP_aes_256_gcm") == []


@pytest.mark.parametrize(
    "relative_path, module",
    [
        ("include/openssl/evp.h", "openssl/evp.h"),
        ("src/include/sodium/core.h", "sodium/core.h"),
        ("monocypher.h", "monocypher.h"),
        ("include.h", "include.h"),
    ],
)
def test_header_module(relative_path: str, module: str) -> None:
    assert header_module(Path("/lib") / relative_path, Path("/lib")) == module


def write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def test_build_go_catalog(tmp_path: Path) -> None:
    write(
        tmp_path / "aead" / "aead.go",
        "package aead\nfunc NewAES256GCM() {}\nfunc Open() {}\nfunc helper() {}\n",
    )
    write(tmp_path / "aead" / "aead_test.go", "package aead\nfunc TestX() {}\n")
    write(tmp_path / "lib.go", "package lib\nfunc Seal() {}\n")
    result = build_catalog(
        load_plugin("go"), tmp_path, "example", prefix="example.com/lib/"
    )
    assert result.unreadable == []
    assert tomllib.loads(result.catalog)["modules"] == {
        "example.com/lib": {"symbols": {"Seal": ["library/example"]}},
        "example.com/lib/aead": {
            "symbols": {
                "NewAES256GCM": ["algorithm/symmetric/block-cipher/AES"],
                "Open": ["library/example"],
            }
        },
    }


def test_build_cpp_catalog(tmp_path: Path) -> None:
    write(tmp_path / "include" / "lib" / "hash.h", "int lib_sha256(const char *in);\n")
    write(tmp_path / "src" / "hash.c", "int lib_sha256(const char *in) { return 0; }\n")
    result = build_catalog(load_plugin("cpp"), tmp_path, "lib")
    assert tomllib.loads(result.catalog)["modules"] == {
        "lib/hash.h": {"symbols": {"lib_sha256": ["algorithm/hash/SHA2"]}}
    }


def test_build_skips_excluded_paths(tmp_path: Path) -> None:
    write(tmp_path / "include" / "lib.h", "int lib_sha256(const char *in);\n")
    write(tmp_path / "test" / "include" / "t.h", "int test_md5(void);\n")
    result = build_catalog(load_plugin("cpp"), tmp_path, "lib", excludes=["test/"])
    assert list(tomllib.loads(result.catalog)["modules"]) == ["lib.h"]


def test_build_lists_unreadable_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, log_sink: io.StringIO
) -> None:
    good = write(tmp_path / "a.h", "int a_sha256(void);\n")
    bad = write(tmp_path / "b.h", "int b_md5(void);\n")
    plugin = load_plugin("cpp")
    definitions = plugin.definitions

    def failing_definitions(path: Path, root: Path) -> list[Definition]:
        if path == bad:
            raise PermissionError(13, "Permission denied", str(path))
        return definitions(path, root)

    monkeypatch.setattr(plugin, "definitions", failing_definitions)
    result = build_catalog(plugin, tmp_path, "lib")
    assert result.unreadable == [bad]
    assert f"cannot read '{bad}'\n" in log_sink.getvalue()
    assert f"parsing '{good}'\n" in log_sink.getvalue()
    assert list(tomllib.loads(result.catalog)["modules"]) == [good.name]


def test_build_go_skips_code_the_go_tool_ignores(tmp_path: Path) -> None:
    for path in [
        "testdata/x.go",
        "_asm/x.go",
        ".hidden/pkg/x.go",
        "internal/poly/x.go",
        "pkg/internal/x.go",
        "vendor/golang.org/x/crypto/x.go",
        "pkg/vendor/x/x.go",
        "pkg/_gen.go",
        "pkg/.tmp.go",
    ]:
        write(tmp_path / path, "package x\nfunc Hidden() {}\n")
    write(tmp_path / "pkg" / "p.go", "package pkg\nfunc Seal() {}\n")
    result = build_catalog(load_plugin("go"), tmp_path, "example", prefix="ex.com/m")
    modules = tomllib.loads(result.catalog)["modules"]
    assert list(modules) == ["ex.com/m/pkg"]
    assert list(modules["ex.com/m/pkg"]["symbols"]) == ["Seal"]


def test_go_definitions_keep_hidden_directory_names(tmp_path: Path) -> None:
    hidden = write(tmp_path / ".hidden" / "pkg" / "x.go", "package x\nfunc F() {}\n")
    top = write(tmp_path / "x.go", "package x\nfunc G() {}\n")
    plugin = load_plugin("go")
    assert plugin.definitions(hidden, tmp_path) == [
        Definition(".hidden/pkg", "F", "x.F")
    ]
    assert plugin.definitions(top, tmp_path) == [Definition("", "G", "x.G")]


@pytest.mark.parametrize(
    "prefix", ["example.com/lib", "example.com/lib/", "example.com/lib//"]
)
def test_build_go_joins_the_prefix_with_one_slash(tmp_path: Path, prefix: str) -> None:
    write(tmp_path / "lib.go", "package lib\nfunc Seal() {}\n")
    write(tmp_path / "aead" / "aead.go", "package aead\nfunc Open() {}\n")
    result = build_catalog(load_plugin("go"), tmp_path, "example", prefix=prefix)
    modules = tomllib.loads(result.catalog)["modules"]
    assert sorted(modules) == ["example.com/lib", "example.com/lib/aead"]


@pytest.mark.parametrize(
    "prefix, module",
    [
        ("", "lib/hash.h"),
        ("vendor", "vendor/lib/hash.h"),
        ("vendor/", "vendor/lib/hash.h"),
    ],
)
def test_build_cpp_joins_the_prefix_with_one_slash(
    tmp_path: Path, prefix: str, module: str
) -> None:
    write(tmp_path / "include" / "lib" / "hash.h", "int lib_sha256(const char *in);\n")
    result = build_catalog(load_plugin("cpp"), tmp_path, "lib", prefix=prefix)
    assert list(tomllib.loads(result.catalog)["modules"]) == [module]


def test_a_built_catalog_finds_uses_of_the_library(tmp_path: Path) -> None:
    write(tmp_path / "lib" / "aead" / "aead.go", "package aead\nfunc Seal() {}\n")
    result = build_catalog(
        load_plugin("go"), tmp_path / "lib", "Example", prefix="example.com/lib"
    )
    catalogs = tmp_path / "catalogs" / "go"
    write(catalogs / "example.toml", result.catalog)
    source = write(
        tmp_path / "app" / "main.go",
        'package main\nimport "example.com/lib/aead"\nfunc main() { aead.Seal() }\n',
    )
    scanner = create_scanner(["go"], [tmp_path / "catalogs"])
    [finding] = scanner.scan([source]).findings
    assert (finding.library, finding.module, finding.api_type) == (
        "Example",
        "example.com/lib/aead",
        "library/Example",
    )
