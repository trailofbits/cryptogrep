import io
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest

from cryptogrep.build import (
    AmbiguousCaseError,
    _alias_values,
    _merge_parameters,
    build_catalog,
    library_commit,
)
from cryptogrep.languages import load_plugin
from cryptogrep.languages.cpp import header_module
from cryptogrep.model import Definition, TypeRef
from cryptogrep.scanner import create_scanner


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
    write(tmp_path / "aead" / "more.go", "package aead\nfunc Open() {}\n")
    write(tmp_path / "lib.go", "package lib\nfunc Seal() {}\n")
    result = build_catalog(
        load_plugin("go"), tmp_path, "example", "v1.2.0", prefix="example.com/lib/"
    )
    assert result.unreadable == []
    assert json.loads(result.catalog) == {
        "library": "example",
        "version": 3,
        "modules": {
            "example.com/lib": {"version": "v1.2.0", "symbols": ["Seal"]},
            "example.com/lib/aead": {
                "version": "v1.2.0",
                "symbols": ["NewAES256GCM", "Open"],
            },
        },
    }


def test_build_cpp_catalog(tmp_path: Path) -> None:
    write(tmp_path / "include" / "lib" / "hash.h", "int lib_sha256(const char *in);\n")
    write(tmp_path / "src" / "hash.c", "int lib_sha256(const char *in) { return 0; }\n")
    result = build_catalog(load_plugin("cpp"), tmp_path, "lib", "1.0")
    assert json.loads(result.catalog)["modules"] == {
        "lib/hash.h": {"version": "1.0", "symbols": ["lib_sha256"]}
    }


def git(directory: Path, *arguments: str) -> str:
    # Isolated from the developer's config and signing, and from any GIT_*
    # variables inherited from an outer process, so the test always commits
    # to `directory` regardless of the machine or environment it runs on.
    environment = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    environment["GIT_CONFIG_GLOBAL"] = os.devnull
    environment["GIT_CONFIG_NOSYSTEM"] = "1"
    return (
        subprocess.run(
            ["git", "-C", str(directory), *arguments],
            check=True,
            capture_output=True,
            timeout=15,
            env=environment,
        )
        .stdout.decode("ascii")
        .strip()
    )


def commit(directory: Path) -> str:
    git(
        directory,
        "-c",
        "user.name=t",
        "-c",
        "user.email=t@t",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-qm",
        "x",
    )
    return git(directory, "rev-parse", "HEAD")


def test_build_records_the_commit_of_the_library_checkout(tmp_path: Path) -> None:
    write(tmp_path / "include" / "lib" / "hash.h", "int lib_sha256(void);\n")
    git(tmp_path, "init", "-q")
    git(tmp_path, "add", ".")
    sha = commit(tmp_path)
    for root in (tmp_path, tmp_path / "include", tmp_path / "include/lib/hash.h"):
        result = build_catalog(load_plugin("cpp"), root, "lib", "1.0")
        [entry] = json.loads(result.catalog)["modules"].values()
        assert entry == {"version": "1.0", "commit": sha, "symbols": ["lib_sha256"]}


def test_library_commit_in_unicode_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "工具 dir"
    write(root / "file", "content")
    git(root, "init", "-q")
    git(root, "add", ".")
    sha = commit(root)
    assert library_commit(root) == sha
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    assert library_commit(root) is None


def test_library_commit_ignores_non_utf8_diagnostics(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run = Mock(wraps=subprocess.run)
    sha = "a" * 40

    def noisy_git(
        args: list[str], **kwargs: object
    ) -> subprocess.CompletedProcess[bytes]:
        script = f"import sys; sys.stderr.buffer.write(bytes([255])); print('{sha}')"
        return run([sys.executable, "-c", script], timeout=15, **kwargs)

    monkeypatch.setattr(subprocess, "run", noisy_git)
    assert library_commit(tmp_path) == sha


def test_build_records_no_commit_outside_a_git_repository(tmp_path: Path) -> None:
    write(tmp_path / "hash.h", "int lib_sha256(void);\n")
    result = build_catalog(load_plugin("cpp"), tmp_path, "lib", "1.0")
    assert "commit" not in json.loads(result.catalog)["modules"]["hash.h"]


def test_build_records_no_commit_in_a_repository_without_commits(
    tmp_path: Path,
) -> None:
    write(tmp_path / "hash.h", "int lib_sha256(void);\n")
    git(tmp_path, "init", "-q")  # a repository without commits has no HEAD
    result = build_catalog(load_plugin("cpp"), tmp_path, "lib", "1.0")
    assert "commit" not in json.loads(result.catalog)["modules"]["hash.h"]


def test_build_ignores_a_git_dir_naming_another_repository(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    other = tmp_path / "other"
    write(other / "x.txt", "x")
    git(other, "init", "-q")
    git(other, "add", ".")
    other_commit = commit(other)

    library = tmp_path / "library"
    write(library / "include" / "lib" / "hash.h", "int lib_sha256(void);\n")
    git(library, "init", "-q")
    git(library, "add", ".")
    library_commit = commit(library)

    monkeypatch.setenv("GIT_DIR", str(other / ".git"))
    result = build_catalog(load_plugin("cpp"), library, "lib", "1.0")
    [entry] = json.loads(result.catalog)["modules"].values()
    assert entry["commit"] == library_commit
    assert entry["commit"] != other_commit


def test_build_skips_excluded_paths(tmp_path: Path) -> None:
    write(tmp_path / "include" / "lib.h", "int lib_sha256(const char *in);\n")
    write(tmp_path / "test" / "include" / "t.h", "int test_md5(void);\n")
    result = build_catalog(
        load_plugin("cpp"), tmp_path, "lib", "1.0", excludes=["test/"]
    )
    assert list(json.loads(result.catalog)["modules"]) == ["lib.h"]


def test_build_lists_unreadable_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, log_sink: io.StringIO
) -> None:
    good = write(tmp_path / "a.h", "int a_sha256(void);\n")
    bad = write(tmp_path / "b.h", "int b_md5(void);\n")
    plugin = load_plugin("cpp")
    definitions = plugin.definitions

    def failing_definitions(
        path: Path, root: Path, grammar: str | None = None
    ) -> list[Definition]:
        if path == bad:
            raise PermissionError(13, "Permission denied", str(path))
        return definitions(path, root, grammar)

    monkeypatch.setattr(plugin, "definitions", failing_definitions)
    result = build_catalog(plugin, tmp_path, "lib", "1.0")
    assert result.unreadable == [bad]
    assert f"cannot read '{bad}'\n" in log_sink.getvalue()
    assert f"parsing '{good}'\n" in log_sink.getvalue()
    assert list(json.loads(result.catalog)["modules"]) == [good.name]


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
    result = build_catalog(
        load_plugin("go"), tmp_path, "example", "1.0", prefix="ex.com/m"
    )
    modules = json.loads(result.catalog)["modules"]
    assert list(modules) == ["ex.com/m/pkg"]
    assert list(modules["ex.com/m/pkg"]["symbols"]) == ["Seal"]


def test_go_definitions_keep_hidden_directory_names(tmp_path: Path) -> None:
    hidden = write(tmp_path / ".hidden" / "pkg" / "x.go", "package x\nfunc F() {}\n")
    top = write(tmp_path / "x.go", "package x\nfunc G() {}\n")
    plugin = load_plugin("go")
    assert plugin.definitions(hidden, tmp_path) == [Definition(".hidden/pkg", "F")]
    assert plugin.definitions(top, tmp_path) == [Definition("", "G")]


@pytest.mark.parametrize(
    "prefix", ["example.com/lib", "example.com/lib/", "example.com/lib//"]
)
def test_build_go_joins_the_prefix_with_one_slash(tmp_path: Path, prefix: str) -> None:
    write(tmp_path / "lib.go", "package lib\nfunc Seal() {}\n")
    write(tmp_path / "aead" / "aead.go", "package aead\nfunc Open() {}\n")
    result = build_catalog(load_plugin("go"), tmp_path, "example", "1.0", prefix=prefix)
    modules = json.loads(result.catalog)["modules"]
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
    result = build_catalog(load_plugin("cpp"), tmp_path, "lib", "1.0", prefix=prefix)
    assert list(json.loads(result.catalog)["modules"]) == [module]


def test_a_built_catalog_finds_uses_of_the_library(tmp_path: Path) -> None:
    write(tmp_path / "lib" / "aead" / "aead.go", "package aead\nfunc Seal() {}\n")
    result = build_catalog(
        load_plugin("go"), tmp_path / "lib", "Example", "1.0", prefix="example.com/lib"
    )
    catalogs = tmp_path / "catalogs" / "go"
    write(catalogs / "example.json", result.catalog)
    source = write(
        tmp_path / "app" / "main.go",
        'package main\nimport "example.com/lib/aead"\nfunc main() { aead.Seal() }\n',
    )
    scanner = create_scanner(["go"], [tmp_path / "catalogs"])
    [finding] = scanner.scan([source]).findings
    assert (finding.library, finding.module, finding.symbol) == (
        "Example",
        "example.com/lib/aead",
        "Seal",
    )
    assert finding.classification is None
    assert finding.columns.algorithm == ""
    assert finding.columns.type == ""


def test_go_definitions_with_type_facts(tmp_path: Path) -> None:
    path = write(
        tmp_path / "aead" / "aead.go",
        "package aead\n"
        'import "crypto/cipher"\n'
        "type Key struct {\n  Cipher cipher.Block\n  inner\n  *Base\n}\n"
        "type Primitive interface {\n  cipher.AEAD\n  Rotate() (*Key, error)\n}\n"
        "var Default = &Key{}\n"
        "func (k *Key) Clone() Key { return *k }\n",
    )
    block = TypeRef("crypto/cipher", "Block")
    key = TypeRef("aead", "Key")
    assert load_plugin("go").definitions(path, tmp_path) == [
        Definition("aead", "Key.Cipher", value_type=block, is_field=True),
        Definition(
            "aead", "Key.Base", value_type=TypeRef("aead", "Base"), is_field=True
        ),
        Definition(
            "aead",
            "Key",
            is_type=True,
            bases=(TypeRef("aead", "inner"), TypeRef("aead", "Base")),
        ),
        Definition("aead", "Primitive.Rotate", returns=(key, TypeRef("aead", "error"))),
        Definition(
            "aead",
            "Primitive",
            is_type=True,
            bases=(TypeRef("crypto/cipher", "AEAD"),),
            is_interface=True,
        ),
        Definition("aead", "Default", value_type=key),
        Definition("aead", "Key.Clone", returns=(key,)),
    ]


def test_go_definitions_of_values(tmp_path: Path) -> None:
    path = write(
        tmp_path / "tls" / "tls.go",
        "package tls\n"
        "type Version uint16\n"
        "type Alias = Version\n"
        "const (\n  VersionTLS10 Version = iota\n  VersionTLS11\n  hidden\n)\n"
        "const Max, Min = 2, 1\n"
        "var Reader, err = open()\n",
    )
    version = TypeRef("tls", "Version")
    assert load_plugin("go").definitions(path, tmp_path) == [
        Definition(
            "tls", "Version", is_type=True, defined_from=TypeRef("tls", "uint16")
        ),
        Definition("tls", "Alias", is_type=True, bases=(version,)),
        Definition("tls", "VersionTLS10", value_type=version),
        Definition("tls", "VersionTLS11", value_type=version),
        Definition("tls", "Max"),
        Definition("tls", "Min"),
        Definition("tls", "Reader"),
    ]


def test_go_definitions_skip_commands(tmp_path: Path) -> None:
    path = write(tmp_path / "cmd" / "tool.go", "package main\nfunc Tool() {}\n")
    assert load_plugin("go").definitions(path, tmp_path) == []


def test_go_module_files(tmp_path: Path) -> None:
    io_file = write(tmp_path / "io" / "io.go", "package io\n")
    write(tmp_path / "io" / "source.GO", "package io\n")
    write(tmp_path / "io" / "io_test.go", "package io\n")
    write(tmp_path / "io" / "fs" / "fs.go", "package fs\n")
    assert load_plugin("go").module_files(tmp_path, "io") == [io_file]
    assert load_plugin("go").module_files(tmp_path, "missing") == []


def test_build_warns_about_field_patterns_that_match_nothing(
    tmp_path: Path, log_sink: io.StringIO
) -> None:
    write(tmp_path / "a" / "a.go", "package a\ntype Key struct {\n  Raw []byte\n}\n")
    patterns = ["a.Key.R*", "a.Key.X*", "a.Key"]
    build_catalog(load_plugin("go"), tmp_path, "a", "v1", fields=patterns)
    warnings = [line for line in log_sink.getvalue().splitlines() if "WARNING" in line]
    assert [line.split(" - ", 1)[1] for line in warnings] == [
        "no field matches 'a.Key.X*'",
        "no field matches 'a.Key'",
    ]


def test_build_go_catalog_with_types(tmp_path: Path) -> None:
    write(
        tmp_path / "aead" / "aead.go",
        "package aead\n"
        'import "crypto/cipher"\n'
        "type Key struct {\n  Cipher cipher.Block\n  Raw []byte\n  inner\n}\n"
        "type Primitive interface {\n  cipher.AEAD\n  Rotate() *Key\n}\n"
        "const (\n  ModeA Mode = iota\n  ModeB\n)\n"
        "type Mode int\n"
        "var Default = Key{}\n"
        "func New(k *Key) (Primitive, error) { return nil, nil }\n"
        "func (k *Key) Clone() Key { return *k }\n"
        "func (k *key) hidden() {}\n",
    )
    write(tmp_path / "cmd" / "tool.go", "package main\nfunc Tool() {}\n")
    result = build_catalog(
        load_plugin("go"),
        tmp_path,
        "example",
        "v1",
        prefix="example.com/lib/",
        fields=["example.com/lib/aead.Key.C*"],
    )
    modules = json.loads(result.catalog)["modules"]
    assert list(modules) == ["example.com/lib/aead"]
    own = {"module": "example.com/lib/aead"}
    assert modules["example.com/lib/aead"] == {
        "version": "v1",
        "symbols": [
            "Default",
            "Key",
            "Key.Cipher",
            "Key.Clone",
            "Mode",
            "ModeA",
            "ModeB",
            "New",
            "Primitive",
            "Primitive.Rotate",
        ],
        "types": {
            "Key": [],
            "Mode": [],
            "Primitive": [{"module": "crypto/cipher", "name": "AEAD"}],
        },
        "returns": {
            "Key.Clone": [{**own, "name": "Key"}],
            "New": [{**own, "name": "Primitive"}, None],
            "Primitive.Rotate": [{**own, "name": "Key"}],
        },
        "fields": {
            "Default": {**own, "name": "Key"},
            "Key.Cipher": {"module": "crypto/cipher", "name": "Block"},
            "ModeA": {**own, "name": "Mode"},
            "ModeB": {**own, "name": "Mode"},
        },
    }


def test_build_copies_members_inherited_from_type_sources(tmp_path: Path) -> None:
    write(
        tmp_path / "std" / "crypto" / "cipher" / "source.GO",
        "package cipher\ntype AEAD interface { Seal() }\n",
    )
    write(
        tmp_path / "std" / "io" / "io.go",
        "package io\n"
        "type Writer interface {\n  Write(p []byte) (n int, err error)\n}\n"
        "type ReadWriter interface {\n  Reader\n  Writer\n}\n"
        "type Reader interface {\n  Read(p []byte) (n int, err error)\n}\n",
    )
    write(
        tmp_path / "lib" / "hash" / "hash.go",
        "package hash\n"
        'import (\n  "crypto/cipher"\n  "io"\n)\n'
        "type Hash interface {\n  io.Writer\n  Sum(b []byte) []byte\n}\n"
        "type XOF interface {\n  io.ReadWriter\n  Read(p []byte) (int, error)\n}\n"
        "type Other interface {\n  cipher.AEAD\n}\n",
    )
    result = build_catalog(
        load_plugin("go"),
        tmp_path / "lib",
        "crypto",
        "go1",
        type_roots=[tmp_path / "std"],
    )
    module = json.loads(result.catalog)["modules"]["hash"]
    assert module["symbols"] == [
        "Hash",
        "Hash.Sum",
        "Hash.Write",
        "Other",
        "XOF",
        "XOF.Read",
        "XOF.Write",
    ]
    assert module["types"] == {
        "Hash": [],
        "Other": [{"module": "crypto/cipher", "name": "AEAD"}],
        "XOF": [],
    }
    assert "returns" not in module


def test_build_copies_members_of_library_bases(tmp_path: Path) -> None:
    write(
        tmp_path / "std" / "io" / "io.go",
        "package io\ntype Writer interface {\n  Write(p []byte) (int, error)\n}\n",
    )
    write(
        tmp_path / "lib" / "hash" / "hash.go",
        'package hash\nimport "io"\n'
        "type Hash interface {\n  io.Writer\n  Sum(b []byte) []byte\n}\n"
        "type Hash32 interface {\n  Hash\n  Sum32() uint32\n}\n",
    )
    write(
        tmp_path / "lib" / "box" / "box.go",
        'package box\nimport "hash"\n'
        "type Inner struct {\n  Key []byte\n}\n"
        "func (i *Inner) Seal() hash.Hash32 { return nil }\n"
        "type Outer struct {\n  Inner\n  Key string\n}\n",
    )
    for type_roots in ([tmp_path / "std"], []):
        result = build_catalog(
            load_plugin("go"),
            tmp_path / "lib",
            "crypto",
            "go1",
            type_roots=type_roots,
            fields=["box.*"],
        )
        modules = json.loads(result.catalog)["modules"]
        write_members = ["Hash.Write", "Hash32.Write"] if type_roots else []
        assert modules["hash"]["symbols"] == sorted(
            ["Hash", "Hash.Sum", "Hash32", "Hash32.Sum", "Hash32.Sum32"] + write_members
        )
        assert modules["hash"]["types"]["Hash32"] == [
            {"module": "hash", "name": "Hash"}
        ]
        # Outer's own field `Key` hides the promoted one.
        box = modules["box"]
        assert box["symbols"] == [
            "Inner",
            "Inner.Key",
            "Inner.Seal",
            "Outer",
            "Outer.Inner",
            "Outer.Key",
            "Outer.Seal",
        ]
        assert box["returns"]["Outer.Seal"] == [{"module": "hash", "name": "Hash32"}]
        assert box["fields"] == {
            "Inner.Key": None,
            "Outer.Inner": {"module": "box", "name": "Inner"},
            "Outer.Key": None,
        }


def test_build_gives_a_defined_type_the_members_go_gives_it(tmp_path: Path) -> None:
    write(
        tmp_path / "std" / "hash" / "hash.go",
        "package hash\ntype Hash interface {\n  Sum(b []byte) []byte\n}\n"
        "type Named Hash\n",
    )
    write(
        tmp_path / "lib" / "box" / "box.go",
        'package box\nimport "hash"\n'
        "type Alg int\n"
        'func (a Alg) String() string { return "" }\n'
        "type Insecure Alg\n"
        "type Inner struct {\n  Key []byte\n}\n"
        "func (i Inner) Seal() {}\n"
        "type Base struct {\n  Inner\n  Raw []byte\n}\n"
        "func (b Base) Open() {}\n"
        "type Derived Base\n"
        "type Again Derived\n"
        "type AEAD interface {\n  Seal()\n}\n"
        "type Primitive AEAD\n"
        "type Digest hash.Named\n"
        "type Pointer *Base\n",
    )
    for type_roots in ([tmp_path / "std"], []):
        result = build_catalog(
            load_plugin("go"),
            tmp_path / "lib",
            "box",
            "v1",
            type_roots=type_roots,
            fields=["box.*"],
        )
        box = json.loads(result.catalog)["modules"]["box"]
        # Only an interface gives a type defined from it its methods; a
        # struct gives it its fields and the members it promotes. A type
        # source's interface is not kept as a base, but its members are
        # copied; an unknown type gives nothing, and so does a pointer.
        inner = [{"module": "box", "name": "Inner"}]
        assert box["types"] == {
            "AEAD": [],
            "Again": inner,
            "Alg": [],
            "Base": inner,
            "Derived": inner,
            "Digest": [],
            "Inner": [],
            "Insecure": [],
            "Pointer": [],
            "Primitive": [{"module": "box", "name": "AEAD"}],
        }
        digest = ["Digest.Sum"] if type_roots else []
        assert box["symbols"] == sorted(
            [
                *("AEAD", "AEAD.Seal", "Alg", "Alg.String", "Insecure"),
                *("Inner", "Inner.Key", "Inner.Seal"),
                *("Base", "Base.Inner", "Base.Key", "Base.Open", "Base.Raw"),
                *("Base.Seal", "Derived", "Derived.Inner", "Derived.Key"),
                *("Derived.Raw", "Derived.Seal", "Again", "Again.Inner"),
                *("Again.Key", "Again.Raw", "Again.Seal"),
                *("Primitive", "Primitive.Seal", "Digest", *digest, "Pointer"),
            ]
        )


def test_build_warns_about_unreadable_type_source_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    unreadable = write(tmp_path / "std" / "io" / "io.go", "package io\n")
    write(
        tmp_path / "lib" / "hash.go",
        'package hash\nimport "io"\ntype Hash interface {\n  io.Writer\n}\n',
    )
    plugin = load_plugin("go")
    definitions = plugin.definitions

    def failing(path: Path, root: Path, grammar: str | None = None) -> list[Definition]:
        if path == unreadable:
            raise PermissionError(13, "Permission denied", str(path))
        return definitions(path, root, grammar)

    monkeypatch.setattr(plugin, "definitions", failing)
    result = build_catalog(
        plugin, tmp_path / "lib", "x", "1", type_roots=[tmp_path / "std"]
    )
    assert result.unreadable == [unreadable]
    # The base stays, since its members could not be read.
    module = json.loads(result.catalog)["modules"][""]
    assert module["types"] == {"Hash": [{"module": "io", "name": "Writer"}]}


def test_build_lists_an_alias_only_if_its_target_is_a_symbol(tmp_path: Path) -> None:
    write(
        tmp_path / "include" / "lib" / "a.h",
        "int new_name(void);\n#define old_name new_name\n#define chained old_name\n"
        "#define other missing\n",
    )
    result = build_catalog(load_plugin("cpp"), tmp_path, "lib", "1.0", grammar="c")
    assert json.loads(result.catalog)["modules"]["lib/a.h"]["symbols"] == [
        "chained",
        "new_name",
        "old_name",
    ]


def test_build_resolves_c_type_references_by_name(tmp_path: Path) -> None:
    write(tmp_path / "include" / "lib" / "types.h", "typedef struct ctx_st CTX;\n")
    write(
        tmp_path / "include" / "lib" / "a.h",
        "CTX *ctx_new(void);\nunknown_t *u(void);\n",
    )
    result = build_catalog(load_plugin("cpp"), tmp_path, "lib", "1.0", grammar="c")
    modules = json.loads(result.catalog)["modules"]
    assert modules["lib/a.h"]["returns"] == {
        "ctx_new": [{"module": "lib/types.h", "name": "CTX"}]
    }
    assert modules["lib/types.h"]["types"] == {"CTX": []}


def test_build_uses_the_given_grammar(tmp_path: Path) -> None:
    write(tmp_path / "include" / "lib" / "a.h", "int f(T *t, int (*init)(C *c));\n")
    plugin = load_plugin("cpp")
    for grammar, symbols in ((None, []), ("c", ["f"])):
        result = build_catalog(plugin, tmp_path, "lib", "1.0", grammar=grammar)
        modules = json.loads(result.catalog)["modules"]
        assert modules.get("lib/a.h", {"symbols": []})["symbols"] == symbols


def write_reexporting_library(root: Path) -> None:
    include = root / "include" / "lib"
    write(include / "types.h", "typedef struct c_st CTX;\n")
    write(include / "core.h", "#include <lib/types.h>\nint core(void);\n")
    write(include / "evp.h", '#include "core.h"\nint evp(void);\n')
    write(include / "all.h", "#include <lib/evp.h>\n#include <stdio.h>\n")


def test_headers_that_include_a_module_are_its_paths(tmp_path: Path) -> None:
    write_reexporting_library(tmp_path)
    result = build_catalog(load_plugin("cpp"), tmp_path, "lib", "1.0")
    modules = json.loads(result.catalog)["modules"]
    assert modules["lib/types.h"]["paths"] == [
        "lib/all.h",
        "lib/core.h",
        "lib/evp.h",
        "lib/types.h",
    ]
    assert modules["lib/evp.h"]["paths"] == ["lib/all.h", "lib/evp.h"]
    assert "lib/all.h" not in modules  # it declares nothing itself


def test_paths_are_joined_with_the_prefix(tmp_path: Path) -> None:
    write_reexporting_library(tmp_path)
    result = build_catalog(load_plugin("cpp"), tmp_path, "lib", "1.0", prefix="x")
    modules = json.loads(result.catalog)["modules"]
    assert modules["x/lib/evp.h"]["paths"] == ["x/lib/all.h", "x/lib/evp.h"]


def test_include_cycles_in_a_library_terminate(tmp_path: Path) -> None:
    write(tmp_path / "a.h", '#include "b.h"\nint a(void);\n')
    write(tmp_path / "b.h", '#include "a.h"\nint b(void);\n')
    modules = json.loads(
        build_catalog(load_plugin("cpp"), tmp_path, "lib", "1.0").catalog
    )["modules"]
    assert modules["a.h"]["paths"] == ["a.h", "b.h"]
    assert modules["b.h"]["paths"] == ["a.h", "b.h"]


def test_a_type_is_found_through_the_header_that_includes_it(tmp_path: Path) -> None:
    write_reexporting_library(tmp_path / "lib")
    result = build_catalog(load_plugin("cpp"), tmp_path / "lib", "Lib", "1.0")
    write(tmp_path / "catalogs" / "cpp" / "lib.json", result.catalog)
    source = write(
        tmp_path / "app" / "main.c",
        "#include <lib/evp.h>\nvoid f(void) { core(); }\n",
    )
    scanner = create_scanner(["cpp"], [tmp_path / "catalogs"])
    [finding] = scanner.scan([source]).findings
    assert (finding.module, finding.symbol) == ("lib/core.h", "core")


def write_botan(root: Path) -> None:
    include = root / "include" / "botan"
    write(
        include / "buf_comp.h",
        "namespace Botan {\nclass Buffered_Computation {\n  public:\n"
        "    void update(const uint8_t in[], size_t length);\n};\n}\n",
    )
    write(
        include / "hash.h",
        "#include <botan/buf_comp.h>\nnamespace Botan {\n"
        "class HashFunction : public Buffered_Computation {\n  public:\n"
        "    static std::unique_ptr<HashFunction> create(std::string_view name);\n"
        "    virtual void final(uint8_t out[]);\n};\n}\n",
    )


def test_build_resolves_cpp_references_in_enclosing_namespaces(
    tmp_path: Path,
) -> None:
    write_botan(tmp_path)
    modules = json.loads(
        build_catalog(load_plugin("cpp"), tmp_path, "Botan", "3").catalog
    )["modules"]
    assert modules["botan/hash.h"]["types"] == {
        "Botan::HashFunction": [
            {"module": "botan/buf_comp.h", "name": "Botan::Buffered_Computation"}
        ]
    }
    assert modules["botan/hash.h"]["returns"] == {
        "Botan::HashFunction::create": [
            {"module": "botan/hash.h", "name": "Botan::HashFunction"}
        ]
    }


def test_build_copies_cpp_base_members_onto_subtypes(tmp_path: Path) -> None:
    write_botan(tmp_path)
    modules = json.loads(
        build_catalog(load_plugin("cpp"), tmp_path, "Botan", "3").catalog
    )["modules"]
    assert modules["botan/hash.h"]["symbols"] == [
        "Botan::HashFunction",
        "Botan::HashFunction::create",
        "Botan::HashFunction::final",
        "Botan::HashFunction::update",
    ]


def test_a_built_cpp_catalog_types_method_calls(tmp_path: Path) -> None:
    write_botan(tmp_path / "botan")
    result = build_catalog(load_plugin("cpp"), tmp_path / "botan", "Botan", "3")
    write(tmp_path / "catalogs" / "cpp" / "botan.json", result.catalog)
    source = write(
        tmp_path / "app" / "main.cpp",
        "#include <botan/hash.h>\n"
        'void f() { auto h = Botan::HashFunction::create("SHA-256"); '
        "h->update(nullptr, 0); }\n",
    )
    scanner = create_scanner(["cpp"], [tmp_path / "catalogs"])
    found = scanner.scan([source]).findings
    assert [f.symbol for f in found] == [
        "Botan::HashFunction::create",
        "Botan::HashFunction::update",
    ]


CONSTANTS = (
    "#define NID_sha256 672\n"
    "#define NID_md5 4\n"
    "#define TLS1_VERSION 0x0301\n"
    '#define SN_sha256 "SHA256"\n'
    "#define EVP_PKEY_SHA NID_sha256\n"
    "#define OTHER_ALIAS NID_md5\n"
    "#define MACRO(x) (x)\n"
    "int lib_hash(int nid);\n"
    "#define lib_hash_alias lib_hash\n"
)


def test_build_lists_selected_constants(tmp_path: Path) -> None:
    write(tmp_path / "include" / "lib" / "obj.h", CONSTANTS)
    result = build_catalog(
        load_plugin("cpp"),
        tmp_path,
        "lib",
        "1.0",
        constants=["lib/obj.h.NID_sha*", "lib/obj.h.TLS1_*", "lib/obj.h.EVP_PKEY_*"],
    )
    assert json.loads(result.catalog)["modules"]["lib/obj.h"]["symbols"] == [
        "EVP_PKEY_SHA",
        "MACRO",
        "NID_sha256",
        "TLS1_VERSION",
        "lib_hash",
        "lib_hash_alias",
    ]


def test_build_lists_enumerators_matching_constant(tmp_path: Path) -> None:
    write(
        tmp_path / "include" / "lib" / "a.h",
        "typedef enum { MD_NONE = 0, MD_SHA256 = 9, MD_SHA512 } md_type_t;\n",
    )
    result = build_catalog(
        load_plugin("cpp"), tmp_path, "lib", "1.0", constants=["lib/a.h.MD_SHA*"]
    )
    assert json.loads(result.catalog)["modules"]["lib/a.h"]["symbols"] == [
        "MD_SHA256",
        "MD_SHA512",
        "md_type_t",
    ]


def test_build_lists_expressions_of_constants(tmp_path: Path) -> None:
    write(
        tmp_path / "include" / "lib" / "a.h",
        "#define C1 0x10\n#define C2 ((t) 0x02)\n#define C3 (C1|C2)\n"
        "#define C4 (C3|X)\n#define C5 (C6)\n#define C6 (C5)\n"
        '#define C7 (CB << 1)\n#define CB C1\n#define CS L"AES"\n',
    )
    result = build_catalog(
        load_plugin("cpp"), tmp_path, "lib", "1.0", constants=["lib/a.h.C*"]
    )
    module = json.loads(result.catalog)["modules"]["lib/a.h"]
    # X is no constant of the library, and C5 and C6 only name each other.
    assert module["symbols"] == ["C1", "C2", "C3", "C7", "CB", "CS"]
    # Expressions are not computed: they have no value.
    assert module["values"] == {"C1": 16, "C2": 2, "CB": 16, "CS": "AES"}


def test_build_gives_an_alias_of_a_listed_constant_its_value(tmp_path: Path) -> None:
    write(
        tmp_path / "include" / "lib" / "a.h",
        '#define BC_SHA1 L"SHA1"\n#define OTHER 5\n',
    )
    write(
        tmp_path / "include" / "lib" / "b.h",
        '#include "a.h"\n#define NC_SHA1 BC_SHA1\n#define NC_SHA1_TOO NC_SHA1\n'
        "#define NC_OTHER OTHER\n#if A\n#define NC_MAX 0\n#else\n"
        "#define NC_MAX NC_EXPR\n#endif\n#define NC_EXPR (NC_ONE | 2)\n"
        "#define NC_ONE 1\n",
    )
    result = build_catalog(
        load_plugin("cpp"),
        tmp_path,
        "lib",
        "1.0",
        constants=["lib/a.h.BC_*", "lib/b.h.NC_*"],
    )
    module = json.loads(result.catalog)["modules"]["lib/b.h"]
    assert module["symbols"] == [
        "NC_EXPR",
        "NC_MAX",
        "NC_ONE",
        "NC_OTHER",
        "NC_SHA1",
        "NC_SHA1_TOO",
    ]
    # OTHER is not listed, so NC_OTHER has no value, and NC_MAX is 0 in one
    # branch only.
    assert module["values"] == {
        "NC_ONE": 1,
        "NC_SHA1": "SHA1",
        "NC_SHA1_TOO": "SHA1",
    }


def test_build_lists_no_constants_by_default(tmp_path: Path) -> None:
    write(tmp_path / "include" / "lib" / "obj.h", CONSTANTS)
    result = build_catalog(load_plugin("cpp"), tmp_path, "lib", "1.0")
    assert json.loads(result.catalog)["modules"]["lib/obj.h"]["symbols"] == [
        "MACRO",
        "lib_hash",
        "lib_hash_alias",
    ]


def test_build_warns_about_constant_patterns_that_match_nothing(
    tmp_path: Path, log_sink: io.StringIO
) -> None:
    write(tmp_path / "include" / "lib" / "obj.h", CONSTANTS)
    patterns = ["lib/obj.h.NID_*", "lib/obj.h.SSL_*"]
    build_catalog(load_plugin("cpp"), tmp_path, "lib", "1.0", constants=patterns)
    warnings = [line for line in log_sink.getvalue().splitlines() if "WARNING" in line]
    assert [line.split(" - ", 1)[1] for line in warnings] == [
        "no constant matches 'lib/obj.h.SSL_*'"
    ]


def test_go_constants_are_always_listed(tmp_path: Path) -> None:
    write(tmp_path / "a" / "a.go", "package a\nconst Size = 32\n")
    result = build_catalog(load_plugin("go"), tmp_path, "a", "v1", constants=["x"])
    assert json.loads(result.catalog)["modules"]["a"]["symbols"] == ["Size"]


def test_a_pattern_naming_an_alias_of_a_listed_constant_is_used(
    tmp_path: Path, log_sink: io.StringIO
) -> None:
    write(tmp_path / "include" / "lib" / "obj.h", CONSTANTS)
    patterns = ["lib/obj.h.NID_sha256", "lib/obj.h.EVP_PKEY_SHA"]
    result = build_catalog(
        load_plugin("cpp"), tmp_path, "lib", "1.0", constants=patterns
    )
    symbols = json.loads(result.catalog)["modules"]["lib/obj.h"]["symbols"]
    assert "EVP_PKEY_SHA" in symbols
    assert "no constant matches" not in log_sink.getvalue()


# Building from definitions that re-export, are private, overloaded or have
# parameters. The Python plugin's own `definitions` are tested elsewhere;
# here they come from tables, one per file.
Files = dict[str, list[Definition]]


def build_definitions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    files: Files,
    types: Files | None = None,
    private: tuple[str, ...] = (),
    fields: tuple[str, ...] = (),
) -> dict[str, dict[str, Any]]:
    plugin = load_plugin("python")
    library = tmp_path / "lib"
    sources = tmp_path / "types"
    tables = {library: files, sources: types or {}}
    for root, table in tables.items():
        for relative in table:
            write(root / relative, "")

    def definitions(
        path: Path, root: Path, grammar: str | None = None
    ) -> list[Definition]:
        return tables[root].get(path.relative_to(root).as_posix(), [])

    def module_files(root: Path, module: str) -> list[Path]:
        path = root / f"{module.replace('.', '/')}.py"
        return [path] if path.is_file() else []

    monkeypatch.setattr(plugin, "definitions", definitions)
    monkeypatch.setattr(plugin, "module_files", module_files)
    result = build_catalog(
        plugin,
        library,
        "lib",
        "1",
        type_roots=[sources] if types else [],
        fields=fields,
        private=private,
    )
    modules = json.loads(result.catalog)["modules"]
    for entry in modules.values():
        del entry["version"]
    return modules


def ref(module: str, name: str) -> dict[str, str]:
    return {"module": module, "name": name}


def test_overloads_agreeing_keep_the_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = {
        "m.py": [
            Definition("m", "Key", is_type=True),
            Definition("m", "load", returns=(TypeRef("m", "Key"),)),
            Definition("m", "load", returns=(TypeRef("m", "Key"),)),
        ]
    }
    assert build_definitions(tmp_path, monkeypatch, files) == {
        "m": {
            "symbols": ["Key", "load"],
            "types": {"Key": []},
            "returns": {"load": [ref("m", "Key")]},
        }
    }


def test_overloads_disagreeing_take_the_nearest_common_base(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    context = TypeRef("m", "CipherContext")
    files = {
        "m.py": [
            Definition("m", "CipherContext", is_type=True),
            Definition("m", "AEADContext", is_type=True, bases=(context,)),
            Definition(
                "m",
                "AEADEncryptionContext",
                is_type=True,
                bases=(TypeRef("m", "AEADContext"),),
            ),
            Definition("m", "Cipher", is_type=True),
            Definition(
                "m",
                "Cipher.encryptor",
                returns=(TypeRef("m", "AEADEncryptionContext"),),
            ),
            Definition("m", "Cipher.encryptor", returns=(context,)),
            Definition("m", "Other", is_type=True),
            Definition("m", "new", returns=(TypeRef("m", "Other"),)),
            Definition("m", "new", returns=(context,)),
            Definition("m", "Cipher.version", value_type=context, is_field=True),
            Definition("m", "Cipher.version", value_type=None, is_field=True),
        ]
    }
    modules = build_definitions(tmp_path, monkeypatch, files)
    assert modules["m"]["returns"] == {"Cipher.encryptor": [ref("m", "CipherContext")]}
    assert "fields" not in modules["m"]


def test_build_writes_named_type(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = {
        "m.py": [
            Definition("m", "Factory", is_type=True),
            Definition("m", "Factory.spec", named_type=2),
        ]
    }
    assert build_definitions(tmp_path, monkeypatch, files)["m"] == {
        "symbols": ["Factory", "Factory.spec"],
        "types": {"Factory": []},
        "argument_returns": {"Factory.spec": {"argument": 2, "named_type": True}},
    }


def test_overload_merge_keeps_named_type(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = {
        "m.py": [
            # `decode(String)` and `<S> S decode(String, Class<S>)`.
            Definition("m", "decode", returns=(TypeRef("m", "Key"),)),
            Definition("m", "decode", named_type=2),
            # Two overloads that take the class at different positions.
            Definition("m", "spec", named_type=1),
            Definition("m", "spec", named_type=2),
            Definition("m", "Key", is_type=True),
        ]
    }
    modules = build_definitions(tmp_path, monkeypatch, files)
    assert modules["m"]["argument_returns"] == {
        "decode": {"argument": 2, "named_type": True}
    }
    assert "returns" not in modules["m"]


def test_overload_parameters_are_numbered_by_the_longest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = {
        "hmac.py": [
            Definition("hmac", "new", parameters=("key", "msg", "digestmod")),
            Definition("hmac", "new", parameters=("key", "*", "digestmod")),
            # `msg` is the second positional parameter here as well, but
            # `size` is not where the longest overload has it.
            Definition("hmac", "digest", parameters=("key", "msg", "size")),
            Definition("hmac", "digest", parameters=("key", "size")),
        ]
    }
    assert build_definitions(tmp_path, monkeypatch, files)["hmac"]["parameters"] == {
        "digest": ["key", "msg"],
        "new": ["key", "msg", "digestmod"],
    }


def test_parameters_are_written_for_listed_callables(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = {
        "m.py": [
            Definition("m", "Cipher", is_type=True, parameters=("algorithm", "mode")),
            Definition("m", "Cipher.encryptor"),
            Definition("m", "generate", parameters=("*", "key_size")),
            Definition("m", "Cipher.mode", is_field=True, parameters=("x",)),
        ]
    }
    assert build_definitions(tmp_path, monkeypatch, files)["m"]["parameters"] == {
        "Cipher": ["algorithm", "mode"],
        "generate": ["key_size"],
    }


def test_reexport_lists_the_name_at_the_canonical_module(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = {
        "pkg/__init__.py": [
            Definition("pkg", "Cipher", reexport_of=TypeRef("pkg.base", "Cipher")),
        ],
        "pkg/base.py": [
            Definition("pkg.base", "Cipher", is_type=True),
            Definition(
                "pkg.base", "Cipher.encryptor", returns=(TypeRef("pkg.base", "Cipher"),)
            ),
        ],
    }
    assert build_definitions(tmp_path, monkeypatch, files) == {
        "pkg": {
            "paths": ["pkg", "pkg.base"],
            "symbols": ["Cipher", "Cipher.encryptor"],
            "types": {"Cipher": []},
            "returns": {"Cipher.encryptor": [ref("pkg", "Cipher")]},
        }
    }


def test_renamed_reexport_of_a_private_original(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    hash_type = TypeRef("_hashlib", "HASH")
    files = {
        "hashlib.py": [
            Definition(
                "hashlib", "sha256", reexport_of=TypeRef("_hashlib", "openssl_sha256")
            ),
        ],
        "_hashlib.py": [
            Definition(
                "_hashlib", "openssl_sha256", returns=(hash_type,), private=True
            ),
            Definition("_hashlib", "HASH", is_type=True, private=True),
            Definition("_hashlib", "HASH.hexdigest", private=True),
            Definition("_hashlib", "Unused", is_type=True, private=True),
            Definition("_hashlib", "Unused.copy", private=True),
        ],
    }
    assert build_definitions(tmp_path, monkeypatch, files) == {
        "_hashlib": {
            "symbols": ["HASH", "HASH.hexdigest"],
            "types": {"HASH": []},
        },
        "hashlib": {
            "symbols": ["sha256"],
            "returns": {"sha256": [ref("_hashlib", "HASH")]},
        },
    }


def test_reachable_private_types_include_those_of_their_members(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = {
        "m.py": [Definition("m", "new", returns=(TypeRef("_m", "A"),))],
        "_m.py": [
            Definition("_m", "A", is_type=True, private=True),
            Definition("_m", "A.b", returns=(TypeRef("_m", "B"),), private=True),
            Definition("_m", "B", is_type=True, private=True),
            Definition(
                "_m",
                "B.field",
                value_type=TypeRef("_m", "C"),
                is_field=True,
                private=True,
            ),
            Definition("_m", "C", is_type=True, private=True),
        ],
    }
    assert sorted(build_definitions(tmp_path, monkeypatch, files)["_m"]["types"]) == [
        "A",
        "B",
        "C",
    ]


def test_assignment_reexport_into_a_private_module(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rust = "lib._rust.aead"
    files = {
        "lib/aead.py": [
            Definition("lib.aead", "AESGCM", reexport_of=TypeRef(rust, "AESGCM"))
        ],
        "lib/_rust/aead.pyi": [
            Definition(rust, "AESGCM", is_type=True, private=True, parameters=("key",)),
            Definition(rust, "AESGCM.encrypt", private=True),
            Definition(
                rust,
                "AESGCM.generate_key",
                returns=(TypeRef(rust, "AESGCM"),),
                private=True,
            ),
        ],
    }
    assert build_definitions(tmp_path, monkeypatch, files) == {
        "lib.aead": {
            "symbols": ["AESGCM", "AESGCM.encrypt", "AESGCM.generate_key"],
            "types": {"AESGCM": []},
            "returns": {"AESGCM.generate_key": [ref("lib.aead", "AESGCM")]},
            "parameters": {"AESGCM": ["key"]},
        }
    }


def test_reexport_of_a_class_attribute_through_a_reexported_owner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = {
        "x509/__init__.py": [
            Definition(
                "x509", "ExtensionOID", reexport_of=TypeRef("x509.oid", "ExtensionOID")
            ),
            # `OID_KEY_USAGE = ExtensionOID.KEY_USAGE`, with ExtensionOID
            # imported from x509.oid: written as a module path.
            Definition(
                "x509",
                "OID_KEY_USAGE",
                reexport_of=TypeRef("x509.oid.ExtensionOID", "KEY_USAGE"),
            ),
        ],
        "x509/oid.py": [
            Definition(
                "x509.oid", "ExtensionOID", reexport_of=TypeRef("_oid", "ExtensionOID")
            ),
        ],
        "_oid.py": [
            Definition("_oid", "ObjectIdentifier", is_type=True, private=True),
            Definition("_oid", "ExtensionOID", is_type=True, private=True),
            Definition(
                "_oid",
                "ExtensionOID.KEY_USAGE",
                value_type=TypeRef("_oid", "ObjectIdentifier"),
                private=True,
            ),
        ],
    }
    modules = build_definitions(tmp_path, monkeypatch, files)
    assert modules["x509"]["symbols"] == [
        "ExtensionOID",
        "ExtensionOID.KEY_USAGE",
        "OID_KEY_USAGE",
    ]
    assert modules["x509"]["paths"] == ["x509", "x509.oid"]
    assert modules["x509"]["fields"] == {
        "ExtensionOID.KEY_USAGE": ref("_oid", "ObjectIdentifier"),
        "OID_KEY_USAGE": ref("_oid", "ObjectIdentifier"),
    }


def test_reexport_from_a_type_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = {
        "secrets.py": [
            Definition(
                "secrets",
                "compare_digest",
                reexport_of=TypeRef("hmac", "compare_digest"),
            ),
            Definition(
                "secrets", "SystemRandom", reexport_of=TypeRef("random", "SystemRandom")
            ),
            Definition("secrets", "token_bytes"),
        ]
    }
    types = {
        "hmac.py": [Definition("hmac", "compare_digest", parameters=("a", "b"))],
        "random.py": [
            Definition("random", "Random", is_type=True),
            Definition("random", "Random.seed"),
            Definition(
                "random",
                "SystemRandom",
                is_type=True,
                bases=(TypeRef("random", "Random"),),
            ),
            Definition("random", "SystemRandom.randbytes"),
        ],
    }
    assert build_definitions(tmp_path, monkeypatch, files, types) == {
        "secrets": {
            "symbols": [
                "SystemRandom",
                "SystemRandom.randbytes",
                "SystemRandom.seed",
                "compare_digest",
                "token_bytes",
            ],
            "types": {"SystemRandom": []},
            "parameters": {"compare_digest": ["a", "b"]},
        }
    }


def test_private_base_members_are_copied_and_the_base_dropped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = {
        "ssl.py": [
            Definition(
                "ssl",
                "SSLContext",
                is_type=True,
                bases=(TypeRef("_ssl", "_SSLContext"),),
            ),
            Definition("ssl", "SSLContext.wrap_socket"),
            Definition("ssl", "VerifyMode", is_type=True),
        ],
        "_ssl.py": [
            Definition("_ssl", "_SSLContext", is_type=True, private=True),
            Definition("_ssl", "_SSLContext.set_ciphers", private=True),
            Definition(
                "_ssl",
                "_SSLContext.verify_mode",
                is_field=True,
                value_type=TypeRef("ssl", "VerifyMode"),
                private=True,
            ),
        ],
    }
    assert build_definitions(tmp_path, monkeypatch, files, fields=("ssl.*",)) == {
        "ssl": {
            "symbols": [
                "SSLContext",
                "SSLContext.set_ciphers",
                "SSLContext.verify_mode",
                "SSLContext.wrap_socket",
                "VerifyMode",
            ],
            "types": {"SSLContext": [], "VerifyMode": []},
            "fields": {"SSLContext.verify_mode": ref("ssl", "VerifyMode")},
        }
    }


def test_private_patterns_list_private_names(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, log_sink: io.StringIO
) -> None:
    files = {
        "ssl.py": [
            Definition("ssl", "_create_unverified_context", private=True),
            Definition("ssl", "_other", private=True),
            Definition("ssl", "create_default_context"),
        ]
    }
    modules = build_definitions(
        tmp_path,
        monkeypatch,
        files,
        private=("ssl._create_unverified_context", "ssl._missing*"),
    )
    assert modules["ssl"]["symbols"] == [
        "_create_unverified_context",
        "create_default_context",
    ]
    warnings = [line for line in log_sink.getvalue().splitlines() if "WARNING" in line]
    assert [line.split(" - ", 1)[1] for line in warnings] == [
        "no private name matches 'ssl._missing*'"
    ]


def test_private_patterns_select_private_reexports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = {
        "ssl.py": [
            Definition("ssl", "create_default_context"),
            Definition(
                "ssl",
                "_create_default_https_context",
                reexport_of=TypeRef("ssl", "create_default_context"),
                private=True,
            ),
        ]
    }
    modules = build_definitions(
        tmp_path, monkeypatch, files, private=("ssl._create_default_https_context",)
    )
    assert modules["ssl"]["symbols"] == [
        "_create_default_https_context",
        "create_default_context",
    ]


def test_unresolved_reexports_are_dropped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = {
        "m.py": [
            Definition("m", "a", reexport_of=TypeRef("missing", "a")),
            Definition("m", "b", reexport_of=TypeRef("m", "c")),
            Definition("m", "c", reexport_of=TypeRef("m", "b")),
            Definition("m", "d"),
        ]
    }
    assert build_definitions(tmp_path, monkeypatch, files) == {"m": {"symbols": ["d"]}}


def test_references_are_rewritten_to_canonical_locations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = TypeRef("lib._rust.rsa", "RSAPrivateKey")
    files = {
        "lib/rsa.py": [
            Definition("lib.rsa", "RSAPrivateKey", reexport_of=key),
            Definition("lib.rsa", "generate_private_key", returns=(key,)),
        ],
        "lib/_rust/rsa.pyi": [
            Definition("lib._rust.rsa", "RSAPrivateKey", is_type=True, private=True),
            Definition(
                "lib._rust.rsa",
                "RSAPrivateKey.public_key",
                private=True,
                returns=(TypeRef("lib._rust.rsa", "RSAPublicKey"),),
            ),
            Definition("lib._rust.rsa", "RSAPublicKey", is_type=True, private=True),
        ],
    }
    modules = build_definitions(tmp_path, monkeypatch, files)
    assert modules["lib.rsa"]["returns"] == {
        "RSAPrivateKey.public_key": [ref("lib._rust.rsa", "RSAPublicKey")],
        "generate_private_key": [ref("lib.rsa", "RSAPrivateKey")],
    }
    assert modules["lib._rust.rsa"]["symbols"] == ["RSAPublicKey"]


def test_star_reexport_expands(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    files = {
        "crypto.py": [
            Definition("crypto", "*", reexport_of=TypeRef("node:crypto", "*")),
            # A name the module declares itself is not replaced.
            Definition("crypto", "getHashes"),
        ],
        "node.py": [
            Definition("node:crypto", "Hash", is_type=True),
            Definition(
                "node:crypto", "Hash.update", returns=(TypeRef("node:crypto", "Hash"),)
            ),
            Definition(
                "node:crypto", "createHash", returns=(TypeRef("node:crypto", "Hash"),)
            ),
            Definition("node:crypto", "getHashes"),
        ],
    }
    assert build_definitions(tmp_path, monkeypatch, files) == {
        "crypto": {
            "paths": ["crypto", "node:crypto"],
            "symbols": ["Hash", "Hash.update", "createHash", "getHashes"],
            "types": {"Hash": []},
            "returns": {
                "Hash.update": [ref("crypto", "Hash")],
                "createHash": [ref("crypto", "Hash")],
            },
        },
        "node:crypto": {"symbols": ["getHashes"]},
    }


def test_star_reexports_chain(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    files = {
        "a.py": [Definition("a", "*", reexport_of=TypeRef("b", "*"))],
        "b.py": [Definition("b", "*", reexport_of=TypeRef("c.d", "*"))],
        "c.py": [Definition("c.d", "f")],
    }
    modules = build_definitions(tmp_path, monkeypatch, files)
    assert modules == {"a": {"paths": ["a", "b", "c.d"], "symbols": ["f"]}}


def test_star_reexport_of_unknown_module_is_ignored(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = {
        "a.py": [
            Definition("a", "*", reexport_of=TypeRef("missing", "*")),
            Definition("a", "f"),
        ]
    }
    assert build_definitions(tmp_path, monkeypatch, files) == {"a": {"symbols": ["f"]}}


def test_this_results_copied_to_subtypes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    produce = TypeRef("jose", "ProduceJWT")
    files = {
        "jose.py": [
            Definition("jose", "ProduceJWT", is_type=True),
            Definition("jose", "ProduceJWT.setIssuer", returns_this=True),
            Definition("jose", "ProduceJWT.toString"),
            Definition("jose", "SignJWT", is_type=True, bases=(produce,)),
            Definition("jose", "SignJWT.sign"),
            Definition("jose", "EncryptJWT", is_type=True, bases=(produce,)),
        ]
    }
    modules = build_definitions(tmp_path, monkeypatch, files)
    assert modules["jose"]["returns"] == {
        "EncryptJWT.setIssuer": [ref("jose", "EncryptJWT")],
        "ProduceJWT.setIssuer": [ref("jose", "ProduceJWT")],
        "SignJWT.setIssuer": [ref("jose", "SignJWT")],
    }
    assert "SignJWT.toString" in modules["jose"]["symbols"]


def test_literal_overloads_make_argument_returns(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cipher = TypeRef("c", "Cipheriv")
    gcm = TypeRef("c", "CipherGCM")
    ccm = TypeRef("c", "CipherCCM")
    files = {
        "c.py": [
            Definition("c", "Cipheriv", is_type=True),
            Definition("c", "CipherGCM", is_type=True, bases=(cipher,)),
            Definition("c", "CipherCCM", is_type=True, bases=(cipher,)),
            Definition(
                "c",
                "createCipheriv",
                returns=(gcm,),
                literal_parameters=((1, "aes-128-gcm", gcm), (1, "aes-256-gcm", gcm)),
            ),
            Definition(
                "c",
                "createCipheriv",
                returns=(ccm,),
                literal_parameters=((1, "aes-256-ccm", ccm), (1, "aes-256-gcm", ccm)),
            ),
            Definition("c", "createCipheriv", returns=(cipher,)),
        ]
    }
    modules = build_definitions(tmp_path, monkeypatch, files)
    assert modules["c"]["argument_returns"] == {
        "createCipheriv": {
            "argument": 1,
            "strings": {
                "aes-128-gcm": [ref("c", "CipherGCM")],
                "aes-256-ccm": [ref("c", "CipherCCM")],
            },
        }
    }
    assert modules["c"]["returns"] == {"createCipheriv": [ref("c", "Cipheriv")]}


def test_parameter_type_with_an_unlisted_member_is_unknown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    options = TypeRef("t", "Options")
    hidden = TypeRef("t", "Hidden")
    files = {
        "t.py": [
            Definition("t", "Options", is_type=True),
            Definition("t", "Hidden", is_type=True, private=True),
            Definition("t", "f", parameter_types=(frozenset({options, hidden}),)),
        ]
    }
    modules = build_definitions(tmp_path, monkeypatch, files)
    assert "parameter_types" not in modules["t"]


def test_argument_returns_strings_match_without_regard_to_case(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cipher = TypeRef("c", "Cipher")
    gcm = TypeRef("c", "CipherGCM")
    files = {
        "c.py": [
            Definition("c", "Cipher", is_type=True),
            Definition("c", "CipherGCM", is_type=True, bases=(cipher,)),
            Definition(
                "c",
                "create",
                returns=(gcm,),
                literal_parameters=((1, "AES-GCM", gcm),),
            ),
            Definition("c", "create", returns=(cipher,)),
        ]
    }
    modules = build_definitions(tmp_path, monkeypatch, files)
    assert modules["c"]["argument_returns"]["create"] == {
        "argument": 1,
        "strings": {"aes-gcm": [ref("c", "CipherGCM")]},
    }


def test_two_strings_differing_only_in_case_stop_the_build(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cipher = TypeRef("crypto", "Cipher")
    gcm = TypeRef("crypto", "CipherGCM")
    ccm = TypeRef("crypto", "CipherCCM")
    files = {
        "crypto.py": [
            Definition("crypto", "Cipher", is_type=True),
            Definition("crypto", "CipherGCM", is_type=True, bases=(cipher,)),
            Definition("crypto", "CipherCCM", is_type=True, bases=(cipher,)),
            Definition(
                "crypto",
                "createCipheriv",
                returns=(gcm,),
                literal_parameters=((1, "aes-128-gcm", gcm),),
            ),
            Definition(
                "crypto",
                "createCipheriv",
                returns=(ccm,),
                literal_parameters=((1, "AES-128-GCM", ccm),),
            ),
            Definition("crypto", "createCipheriv", returns=(cipher,)),
        ]
    }
    with pytest.raises(AmbiguousCaseError) as e:
        build_definitions(tmp_path, monkeypatch, files)
    assert str(e.value) == (
        "'crypto.createCipheriv' returns different types for 'aes-128-gcm' "
        "and 'AES-128-GCM', which differ only in case"
    )


def test_parameter_types_merge(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    options = TypeRef("t", "ConnectionOptions")
    other = TypeRef("t", "Other")
    files = {
        "t.py": [
            Definition("t", "ConnectionOptions", is_type=True),
            Definition("t", "Other", is_type=True),
            # connect(options), connect(port, options), connect(port, host, options)
            Definition("t", "connect", parameter_types=(frozenset({options}),)),
            Definition(
                "t", "connect", parameter_types=(frozenset(), frozenset({options}))
            ),
            Definition(
                "t",
                "connect",
                parameter_types=(frozenset(), frozenset(), frozenset({options})),
            ),
            # Two types at position 1, an unknown one at position 2.
            Definition("t", "f", parameter_types=(frozenset({options, other}), None)),
            Definition(
                "t", "g", parameter_types=(frozenset({options}), frozenset({options}))
            ),
            Definition("t", "g", parameter_types=(frozenset({options}), None)),
            # A type of another library, as results.
            Definition("t", "h", parameter_types=(frozenset({TypeRef("x", "Y")}),)),
            # A type of the library that it does not export.
            Definition("t", "k", parameter_types=(frozenset({TypeRef("t", "No")}),)),
        ]
    }
    modules = build_definitions(tmp_path, monkeypatch, files)
    assert modules["t"]["parameter_types"] == {
        "connect": {
            "1": ref("t", "ConnectionOptions"),
            "2": ref("t", "ConnectionOptions"),
            "3": ref("t", "ConnectionOptions"),
        },
        "g": {"1": ref("t", "ConnectionOptions")},
        "h": {"1": ref("x", "Y")},
    }


def test_build_reads_build_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    graph = write(tmp_path / "lib" / "Lib.symbols.json", "{}")
    write(tmp_path / "lib" / "other.json", "{}")
    write(tmp_path / "lib" / "a.h", "int lib_sha256(void);\n")
    plugin = load_plugin("cpp")
    monkeypatch.setattr(plugin, "build_files", ("*.symbols.json",))
    definitions = plugin.definitions
    read: list[Path] = []

    def recording(
        path: Path, root: Path, grammar: str | None = None
    ) -> list[Definition]:
        read.append(path)
        if path == graph:
            return [Definition("Lib", "Lib_hash")]
        return definitions(path, root, grammar)

    monkeypatch.setattr(plugin, "definitions", recording)
    result = build_catalog(plugin, tmp_path, "lib", "1.0")
    assert sorted(p.name for p in read) == ["Lib.symbols.json", "a.h"]
    assert sorted(json.loads(result.catalog)["modules"]) == ["Lib", "lib/a.h"]


def test_merge_parameters_ignores_underscore() -> None:
    assert _merge_parameters(
        [("_", "using", "nonce"), ("_", "using", "nonce", "authenticating")]
    ) == ("_", "using", "nonce", "authenticating")
    assert _merge_parameters([("_", "_", "x"), ("_", "x")]) == ("_", "_")
    assert _merge_parameters([("_", "data"), ("data", "_")]) == ("_",)
    assert _merge_parameters([("a", "_"), ("_", "b")]) == ("a", "_")


def test_build_writes_values(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    files = {
        "m.py": [
            Definition("m", "AES", value="AES"),
            Definition("m", "MODE", value=1),
            Definition("m", "other"),
        ]
    }
    assert build_definitions(tmp_path, monkeypatch, files)["m"] == {
        "symbols": ["AES", "MODE", "other"],
        "values": {"AES": "AES", "MODE": 1},
    }


def test_build_drops_conflicting_values(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = {
        "m.py": [
            Definition("m", "A", value="AES"),
            Definition("m", "A", value="AES"),
            Definition("m", "B", value="AES"),
            Definition("m", "B", value="DES"),
            Definition("m", "C", value="AES"),
            Definition("m", "C"),
        ]
    }
    assert build_definitions(tmp_path, monkeypatch, files)["m"] == {
        "symbols": ["A", "B", "C"],
        "values": {"A": "AES"},
    }


def test_build_writes_no_values_for_unlisted_fields(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = {
        "m.py": [
            Definition("m", "T", is_type=True),
            Definition("m", "T.a", is_field=True, value="AES"),
            Definition("m", "T.b", is_field=True, value="GCM"),
        ]
    }
    assert build_definitions(tmp_path, monkeypatch, files, fields=("m.T.b",))["m"] == {
        "symbols": ["T", "T.b"],
        "types": {"T": []},
        "values": {"T.b": "GCM"},
        "fields": {"T.b": None},
    }


def test_build_writes_varargs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    files = {
        "m.py": [
            Definition("m", "join", varargs=2),
            Definition("m", "join", varargs=2),
            Definition("m", "pick", varargs=1),
            Definition("m", "pick"),
            Definition("m", "other"),
        ]
    }
    assert build_definitions(tmp_path, monkeypatch, files)["m"] == {
        "symbols": ["join", "other", "pick"],
        "varargs": {"join": 2},
    }


def test_an_alias_of_a_name_whose_definitions_disagree_has_no_value() -> None:
    # `#if A / #define K 0 / #else / #define K K1 / #endif / #define K1 1`:
    # K has no value, also not on the definition that names K1.
    definitions = [
        Definition("m.h", "K", is_constant=True, value=0),
        Definition("m.h", "K", alias_of="K1"),
        Definition("m.h", "K1", is_constant=True, value=1),
    ]
    assert [d.value for d in _alias_values(definitions)] == [0, None, 1]
