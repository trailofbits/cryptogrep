import importlib
import json
import os
import re
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from functools import partial
from pathlib import Path
from typing import Any
from unittest.mock import DEFAULT, Mock

import pytest
from click.testing import CliRunner
from cyclonedx import validate_cbom
from filesystem import deny_listing
from sarif import validate_sarif
from test_languages import make_plugin_package

from cryptogrep import __version__, cbom
from cryptogrep import cache as cache_module
from cryptogrep import cli as cli_module
from cryptogrep.cli import exiting_on_termination, main

FIXTURES = Path(__file__).parent / "fixtures"
FIXTURE = FIXTURES / "go" / "stdlib.go"
# The fixtures without go/policies.go, cpp/policies.c, cpp/sodium.c,
# cpp/windows_*.c and cpp/mbedtls_*.c,
# whose many policy results test_acceptance_policies.py pins, and go/methods.go,
# cpp/constants.c, the arguments fixtures, the Python library and flow
# fixtures and the Java, Kotlin, JavaScript, Swift and Objective-C fixtures,
# whose TLS versions, hashes and argument values violate the legacy policy.
OTHER_FIXTURES = (
    # Report examples have their own policy and location checks.
    *("--exclude", "cpp/report_sites.c", "--exclude", "go/report_sites.go"),
    *("--exclude", "go/report_signer.go", "--exclude", "python/report_aes.py"),
    *("--exclude", "python/report_certificates.py"),
    *("--exclude", "policies.*", "--exclude", "sodium.c", "--exclude", "methods.go"),
    *("--exclude", "windows_*.c", "--exclude", "mbedtls_*.c"),
    *("--exclude", "constants.c", "--exclude", "arguments.*"),
    # These use X25519, which the ecc-128 policy flags.
    *("--exclude", "cpp/public_keys.c", "--exclude", "go/public_keys.go"),
    *("--exclude", "python/stdlib.py", "--exclude", "python/flow.py"),
    *("--exclude", "python/cryptography.py", "--exclude", "java/"),
    *("--exclude", "kotlin/"),
    *("--exclude", "javascript/", "--exclude", "swift/", "--exclude", "apple.m"),
    str(FIXTURES),
)


@pytest.fixture(autouse=True)
def isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """Runs in an empty directory: the default cache path is relative to it."""
    directory = tmp_path / "cwd"
    directory.mkdir()
    monkeypatch.chdir(directory)
    yield directory


def uri_path(uri: str) -> str:
    return uri.split("#", 1)[0]


@pytest.mark.parametrize(
    "command",
    [
        [],
        ["scan"],
        ["report"],
        ["report", "libraries"],
        ["report", "algorithms"],
        ["report", "operations"],
        ["report", "policy"],
        ["build"],
    ],
)
def test_help_is_colored(command: list[str]) -> None:
    result = CliRunner().invoke(main, [*command, "--help"], color=True)
    assert result.exit_code == 0, result.output
    assert "\x1b[33mUsage\x1b[0m:" in result.output
    assert "\x1b[33mOptions\x1b[0m:" in result.output
    assert "\x1b[34m--help\x1b[0m" in result.output


def test_help_without_a_terminal_is_plain() -> None:
    result = CliRunner().invoke(main, ["--help"])
    assert "\x1b[" not in result.output


def test_scan_logs_parsing_at_the_default_level() -> None:
    result = CliRunner().invoke(main, ["scan", "-l", "go", str(FIXTURE)])
    assert result.exit_code == 0, result.output
    assert f"🚀 - parsing '{FIXTURE}'" in result.stderr


def test_scan_logs_nothing_above_the_log_level(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LOG_LEVEL", "WARNING")
    result = CliRunner().invoke(main, ["scan", "-l", "go", str(FIXTURE)])
    assert result.exit_code == 0, result.output
    assert "🚀" not in result.stderr


def test_scan_rejects_an_invalid_log_level(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LOG_LEVEL", "VERBOSE")
    result = CliRunner().invoke(main, ["scan", "-l", "go", str(FIXTURE)])
    assert result.exit_code == 2
    assert "VERBOSE" in result.output
    for level in ["TRACE", "DEBUG", "INFO", "WARNING", "ERROR"]:
        assert level in result.output


def test_scan_indents_json_with_four_spaces() -> None:
    result = CliRunner().invoke(main, ["scan", "-l", "go", str(FIXTURE)])
    assert result.exit_code == 0, result.output
    lines = result.stdout.splitlines()
    assert lines[0] == "["
    assert lines[1].startswith("    {")


def test_scan_prints_json_findings() -> None:
    result = CliRunner().invoke(main, ["scan", "-l", "go", str(FIXTURE)])
    assert result.exit_code == 0, result.output
    findings = json.loads(result.stdout)
    # `block` is AES in Encrypt and a parameter in Seal.
    aes, parameter = [f for f in findings if f["text"] == "cipher.NewGCM"]
    assert aes["symbol"] == "NewGCM"
    assert aes["classification"]["algorithm"] == "AES-GCM"
    assert aes["arguments"] == [
        {
            "position": 1,
            "uri": f"{FIXTURE.as_uri()}#L14",
            "text": "aes.NewCipher",
        }
    ]
    assert parameter["classification"]["algorithm"] == {
        "unknown": "selected-by-argument",
        "argument": 1,
    }
    assert "arguments" not in parameter
    [sha] = [f for f in findings if f["text"] == "sha.New"]
    assert sha["classification"]["algorithm"] == "SHA-512"


def test_scan_json_has_only_uri_locations() -> None:
    result = CliRunner().invoke(main, ["scan", "-l", "go", str(FIXTURE)])
    assert result.exit_code == 0, result.output
    findings = json.loads(result.stdout)
    assert findings
    for finding in findings:
        keys = list(finding)
        assert keys[:6] == [
            "uri",
            "text",
            "library",
            "module",
            "symbol",
            "classification",
        ]
        assert keys[6:] in ([], ["arguments"], ["receiver"], ["arguments", "receiver"])
    assert any(
        f["text"] == "aes.NewCipher" and f["uri"] == f"{FIXTURE.as_uri()}#L14"
        for f in findings
    )


def test_scan_ignore_algorithms() -> None:
    # The algorithm column with argument values filled in: hmac.New is
    # HMAC-SHA-256, and cipher.NewGCM is AES-GCM on an AES block.
    arguments = ["scan", str(FIXTURE), "--ignore-algorithms", "^sha|aead|-SHA-256"]
    result = CliRunner().invoke(main, arguments)
    assert result.exit_code == 0, result.output
    texts = {finding["text"] for finding in json.loads(result.stdout)}
    assert {"aes.NewCipher", "cipher.NewGCM"} <= texts
    assert not texts & {"sha.New", "sha256.New", "hmac.New"}


@pytest.mark.parametrize(
    "arguments",
    [
        ["scan", "--ignore-api-types", "x", str(FIXTURE)],
        ["report", "hotspots", str(FIXTURE)],
        ["report", "api-type", str(FIXTURE)],
        ["report", "algorithms", "-t", "x", str(FIXTURE)],
        ["build", "-l", "go", "-n", "x", "--ignore-api-types", "x", str(FIXTURE)],
        ["build", "-l", "go", "-n", "x", "--ignore-algorithms", "x", str(FIXTURE)],
    ],
)
def test_removed_commands_and_options_are_usage_errors(arguments: list[str]) -> None:
    result = CliRunner().invoke(main, arguments)
    assert result.exit_code == 2
    assert "No such " in result.output


def test_scan_extra_catalog_dir(tmp_path: Path) -> None:
    source = tmp_path / "main.go"
    source.write_text(
        'package main\nimport "example.com/kms"\nfunc main() { kms.Wrap() }\n'
    )
    catalogs = tmp_path / "catalogs" / "go"
    catalogs.mkdir(parents=True)
    modules = {"example.com/kms": {"version": "1.0", "symbols": ["Wrap"]}}
    catalog = {"library": "kms", "version": 3, "modules": modules}
    (catalogs / "kms.json").write_text(json.dumps(catalog))
    modules = {"example.com/kms": {"default": {}}}
    classification = {"library": "kms", "version": 3, "modules": modules}
    (catalogs / "kms.classification.json").write_text(json.dumps(classification))
    result = CliRunner().invoke(
        main, ["scan", str(source), "--catalog", str(tmp_path / "catalogs")]
    )
    assert result.exit_code == 0, result.output
    [finding] = json.loads(result.stdout)
    assert (finding["library"], finding["classification"]) == ("kms", {})


def test_catalog_help() -> None:
    result = CliRunner().invoke(main, ["scan", "--help"], terminal_width=200)
    assert (
        "Extra catalog directory, laid out as <dir>/<language>/*.json (Kotlin "
        "reads <dir>/java/)." in " ".join(result.output.split())
    )


def test_scan_defaults_to_current_directory_and_excludes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = 'package main\nimport "crypto/md5"\nfunc main() { md5.Sum(nil) }\n'
    (tmp_path / "vendor").mkdir()
    (tmp_path / "vendor" / "v.go").write_text(source)
    (tmp_path / "a_test.go").write_text(source)
    (tmp_path / "main.go").write_text(source)
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(
        main, ["scan", "--exclude", "vendor", "--exclude", "*_test.go"]
    )
    assert result.exit_code == 0, result.output
    [finding] = json.loads(result.stdout)
    assert uri_path(finding["uri"]) == (tmp_path / "main.go").as_uri()


def test_scan_accepts_several_paths(tmp_path: Path) -> None:
    source = 'package main\nimport "crypto/md5"\nfunc main() { md5.Sum(nil) }\n'
    (tmp_path / "a.go").write_text(source)
    (tmp_path / "b.go").write_text(source)
    result = CliRunner().invoke(
        main, ["scan", str(tmp_path / "a.go"), str(tmp_path / "b.go")]
    )
    assert result.exit_code == 0, result.output
    assert [uri_path(f["uri"]) for f in json.loads(result.stdout)] == [
        (tmp_path / "a.go").as_uri(),
        (tmp_path / "b.go").as_uri(),
    ]


@pytest.mark.parametrize(
    "command",
    [
        ["scan"],
        ["report", "libraries"],
        ["report", "algorithms"],
        ["report", "operations"],
    ],
)
def test_errors_before_scanning_create_no_cache(
    command: list[str], isolated: Path, tmp_path: Path
) -> None:
    notes = tmp_path / "notes.txt"
    notes.write_text("")
    result = CliRunner().invoke(main, [*command, str(notes)])
    assert result.exit_code == 2
    catalogs = tmp_path / "catalogs" / "go"
    catalogs.mkdir(parents=True)
    (catalogs / "bad.json").write_text('{"library": "bad", "version": 3}')
    catalog = ["--catalog", str(tmp_path / "catalogs")]
    result = CliRunner().invoke(main, [*command, *catalog, str(FIXTURE)])
    assert result.exit_code == 1
    assert list(isolated.iterdir()) == []


@pytest.mark.parametrize(
    "command",
    [
        ["scan"],
        ["report", "libraries"],
        ["report", "algorithms"],
        ["report", "operations"],
        ["build", "-l", "go", "-n", "example", "--library-version", "1"],
    ],
)
@pytest.mark.parametrize(
    "kind", ["device", "fifo"] if hasattr(os, "mkfifo") else ["device"]
)
def test_a_path_that_is_not_a_file_or_directory_is_a_usage_error(
    command: list[str], kind: str, isolated: Path, tmp_path: Path
) -> None:
    if kind == "device":
        path = Path(os.devnull)
    else:
        path = tmp_path / "fifo"
        os.mkfifo(path)
    result = CliRunner().invoke(main, [*command, str(path)])
    assert result.exit_code == 2
    assert (
        f"Error: '{Path(os.path.abspath(path))}' is not a file or directory\n"
        in result.output
    )
    assert list(isolated.iterdir()) == []


@pytest.mark.parametrize(
    "command",
    [
        ["scan", str(FIXTURE)],
        ["report", "libraries", str(FIXTURE)],
        ["report", "algorithms", str(FIXTURE)],
        ["report", "operations", str(FIXTURE)],
    ],
)
def test_an_invalid_ignore_algorithms_pattern_is_a_usage_error(
    command: list[str],
) -> None:
    result = CliRunner().invoke(main, [*command, "--ignore-algorithms", "("])
    assert result.exit_code == 2
    assert result.exception is None or isinstance(result.exception, SystemExit)
    assert (
        "Invalid value for '--ignore-algorithms': '(' is not a valid regular "
        "expression: missing ), unterminated subpattern at position 0"
    ) in result.output


def test_scan_reports_catalog_errors_without_traceback(tmp_path: Path) -> None:
    catalogs = tmp_path / "catalogs" / "go"
    catalogs.mkdir(parents=True)
    (catalogs / "bad.json").write_text('{"library": "bad", "version": 3}')
    result = CliRunner().invoke(
        main, ["scan", str(FIXTURE), "--catalog", str(tmp_path / "catalogs")]
    )
    assert result.exit_code == 1
    assert result.exception is None or isinstance(result.exception, SystemExit)
    assert f"Error: '{catalogs / 'bad.json'}': missing 'modules'" in result.output


def test_scan_reports_classification_errors(tmp_path: Path) -> None:
    catalogs = tmp_path / "catalogs" / "go"
    catalogs.mkdir(parents=True)
    bad = catalogs / "x.classification.json"
    bad.write_text('{"library": "x", "version": 3, "modules": {"m": {"default": {}}}}')
    result = CliRunner().invoke(
        main, ["scan", str(FIXTURE), "--catalog", str(tmp_path / "catalogs")]
    )
    assert result.exit_code == 1
    assert f"Error: '{bad}': no catalog for library 'x'" in result.output


def test_scan_requires_a_language_for_files_of_unknown_type(tmp_path: Path) -> None:
    notes = tmp_path / "notes.txt"
    notes.write_text(
        'package main\nimport "crypto/md5"\nfunc main() { md5.Sum(nil) }\n'
    )
    result = CliRunner().invoke(main, ["scan", str(notes)])
    assert result.exit_code == 2
    assert (
        f"cannot tell the language of '{notes}'; pass one -l/--language to scan it"
    ) in result.output
    result = CliRunner().invoke(main, ["scan", "-l", "go", str(notes)])
    assert result.exit_code == 0, result.output
    assert len(json.loads(result.stdout)) == 1


def test_scan_reports_unreadable_paths_and_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = 'package main\nimport "crypto/md5"\nfunc main() { md5.Sum(nil) }\n'
    (tmp_path / "a.go").write_text(source)
    locked = tmp_path / "locked"
    locked.mkdir()
    deny_listing(monkeypatch, locked)
    result = CliRunner().invoke(main, ["scan", str(tmp_path)])
    assert result.exit_code == 1
    [finding] = json.loads(result.stdout)
    assert uri_path(finding["uri"]) == (tmp_path / "a.go").as_uri()
    assert result.stderr.endswith("could not read 1 path (see warnings above)\n")
    assert f"cannot read '{locked}'\n" in result.stderr


def test_scan_writes_cache_unless_disabled(isolated: Path) -> None:
    result = CliRunner().invoke(main, ["scan", str(FIXTURE), "--no-cache"])
    assert result.exit_code == 0, result.output
    assert not (isolated / "cryptogrep.db").exists()
    first = CliRunner().invoke(main, ["scan", str(FIXTURE)])
    assert first.exit_code == 0, first.output
    assert (isolated / "cryptogrep.db").exists()
    second = CliRunner().invoke(main, ["scan", str(FIXTURE)])
    assert second.exit_code == 0, second.output
    assert second.stdout == first.stdout
    assert "🚀 - using cached results for 'stdlib.go'" in second.stderr


def test_scan_cache_path(tmp_path: Path) -> None:
    cache = tmp_path / "résultats 工具.db"
    args = ["scan", str(FIXTURE), "-c", str(cache)]
    runner = CliRunner()
    disabled = runner.invoke(main, [*args, "--no-cache"])
    assert disabled.exit_code == 0, disabled.output
    assert not cache.exists()
    cold = runner.invoke(main, args)
    assert cold.exit_code == 0, cold.output
    assert cache.exists()
    warm = runner.invoke(main, args)
    assert warm.exit_code == 0, warm.output
    assert "using cached results for 'stdlib.go'" in warm.stderr
    assert warm.stdout == cold.stdout == disabled.stdout
    cache.rename(tmp_path / "closed.db").unlink()


def test_scan_rejects_a_cache_that_is_not_a_cache(tmp_path: Path) -> None:
    cache = tmp_path / "notes.db"
    cache.write_text("not a database\n" * 100)
    result = CliRunner().invoke(
        main, ["scan", str(FIXTURE), "--cache-path", str(cache)]
    )
    assert result.exit_code == 1
    assert result.exception is None or isinstance(result.exception, SystemExit)
    assert (
        f"Error: '{cache}' does not seem to be a cryptogrep cache; "
        "delete it or pass --no-cache\n"
    ) in result.output


def test_scan_continues_without_a_cache_that_is_busy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cache_module, "BUSY_TIMEOUT", 0.1)
    cache = tmp_path / "busy.db"
    expected = CliRunner().invoke(main, ["scan", str(FIXTURE), "--no-cache"])
    CliRunner().invoke(main, ["scan", str(FIXTURES / "cpp"), "-c", str(cache)])
    holder = sqlite3.connect(cache)
    holder.execute("BEGIN IMMEDIATE")
    try:
        result = CliRunner().invoke(main, ["scan", str(FIXTURE), "-c", str(cache)])
    finally:
        holder.rollback()
        holder.close()
    assert result.exit_code == 0, result.output
    assert result.stdout == expected.stdout
    assert f"cannot use the cache '{cache}': database is locked; " in result.stderr
    assert "continuing without it" in result.stderr


@pytest.mark.parametrize(
    "command, expected",
    [
        (["libraries"], "OpenSSL (API use by library)"),
        (["libraries"], "| Algorithm "),
        (["algorithms", "-a", "SHA-256"], "cpp/project/src/main.c#L5"),
        (["operations"], "hash (Matches by location)\n"),
        (["operations"], "| Location                             | Symbol "),
        (["operations", "-o", "encrypt"], "encrypt (Matches by location)\n"),
    ],
)
def test_reports(command: list[str], expected: str) -> None:
    result = CliRunner().invoke(main, ["report", *command, str(FIXTURES)])
    assert result.exit_code == 0, result.output
    assert expected in result.stdout
    assert "\x1b[" not in result.stdout
    assert "💥" not in result.stdout


def test_reports_are_colored_on_a_terminal() -> None:
    result = CliRunner().invoke(
        main, ["report", "libraries", str(FIXTURES)], color=True
    )
    assert result.exit_code == 0, result.output
    assert "\x1b[34m\n  OpenSSL\x1b[0m (API use by library)" in result.stdout


def test_algorithm_report_filters_algorithms() -> None:
    result = CliRunner().invoke(
        main, ["report", "algorithms", "--algorithm", "MD*", str(FIXTURES)]
    )
    assert result.exit_code == 0, result.output
    assert "MD5 (Matches by location)" in result.stdout
    # MD5-SHA1 (Windows' SSL 3.0 hash) matches too; SHA-1 and SHA-256 do not.
    assert "MD5-SHA1 (Matches by location)" in result.stdout
    assert "\n  SHA" not in result.stdout


def test_operation_report_filters_operations() -> None:
    result = CliRunner().invoke(
        main, ["report", "operations", "--operation", "h*", str(FIXTURES)]
    )
    assert result.exit_code == 0, result.output
    assert "hash (Matches by location)" in result.stdout
    assert "encrypt (Matches by location)" not in result.stdout


def test_algorithm_report_selects_every_algorithm_by_default() -> None:
    result = CliRunner().invoke(main, ["report", "algorithms", str(FIXTURES)])
    assert result.exit_code == 0, result.output
    assert "library (Matches by location)" not in result.stdout
    assert "Unknown (Matches by location)" in result.stdout
    assert "MD5 (Matches by location)" in result.stdout


@pytest.mark.parametrize(
    ("command", "text"),
    [
        (
            ["report", "libraries"],
            "Report cryptographic use, ordered by library. Scans PATHS (files, "
            "directories or remote Git repositories, default '.').",
        ),
        (
            ["report", "algorithms"],
            "Report cryptographic use, ordered by algorithm. Scans PATHS (files, "
            "directories or remote Git repositories, default '.').",
        ),
        (
            ["report", "algorithms"],
            "-a, --algorithm GLOB Only report algorithms matching this pattern "
            "(default is '*').",
        ),
        (
            ["report", "operations"],
            "Report cryptographic use, ordered by operation. Scans PATHS (files, "
            "directories or remote Git repositories, default '.').",
        ),
        (
            ["report", "operations"],
            "-o, --operation GLOB Only report operations matching this pattern "
            "(default is '*').",
        ),
        (
            ["report", "policy"],
            "Report the findings that violate each policy rule, and those whose "
            "status is unknown. Scans PATHS (files, directories or remote Git "
            "repositories, default '.').",
        ),
        (
            ["scan"],
            "--ignore-algorithms REGEX Ignore findings whose algorithm matches this "
            "pattern.",
        ),
    ],
)
def test_report_help(command: list[str], text: str) -> None:
    result = CliRunner().invoke(main, [*command, "--help"])
    assert result.exit_code == 0, result.output
    assert text in " ".join(result.output.split())


def test_report_help_lists_the_reports() -> None:
    result = CliRunner().invoke(main, ["report", "--help"], terminal_width=200)
    assert result.exit_code == 0, result.output
    commands = result.output.split("Commands:\n", 1)[1]
    assert [" ".join(line.split()) for line in commands.splitlines()] == [
        "algorithms Report cryptographic use, ordered by algorithm.",
        "libraries Report cryptographic use, ordered by library.",
        "operations Report cryptographic use, ordered by operation.",
        "policy Report the findings that violate each policy rule, and those "
        "whose status is unknown.",
    ]


def test_report_reports_unreadable_paths_and_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = 'package main\nimport "crypto/md5"\nfunc main() { md5.Sum(nil) }\n'
    (tmp_path / "a.go").write_text(source)
    locked = tmp_path / "locked"
    locked.mkdir()
    deny_listing(monkeypatch, locked)
    result = CliRunner().invoke(main, ["report", "libraries", str(tmp_path)])
    assert result.exit_code == 1
    assert "crypto (API use by library)" in result.stdout
    assert "could not read 1 path" in result.stderr
    assert f"cannot read '{locked}'\n" in result.stderr


def test_build(tmp_path: Path) -> None:
    header = tmp_path / "lib" / "include" / "lib" / "hash.h"
    header.parent.mkdir(parents=True)
    header.write_text("int lib_sha256(const char *in);\n")
    (tmp_path / "lib" / "test").mkdir()
    (tmp_path / "lib" / "test" / "t.h").write_text("int t_md5(void);\n")
    result = CliRunner().invoke(
        main,
        [
            *("build", "-l", "cpp", "-n", "lib", "--library-version", "2.1"),
            *(str(tmp_path / "lib"), "--exclude", "test"),
        ],
    )
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout) == {
        "library": "lib",
        "version": 3,
        "modules": {"lib/hash.h": {"version": "2.1", "symbols": ["lib_sha256"]}},
    }
    assert result.stdout.startswith('{\n    "library": "lib",\n')


def test_build_with_a_grammar(tmp_path: Path) -> None:
    header = tmp_path / "include" / "lib" / "a.h"
    header.parent.mkdir(parents=True)
    header.write_text("int f(T *t, int (*init)(C *c));\n")
    result = CliRunner().invoke(
        main,
        [
            *("build", "-l", "cpp", "-n", "lib", "--library-version", "1"),
            *("--grammar", "c", str(tmp_path)),
        ],
    )
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["modules"]["lib/a.h"]["symbols"] == ["f"]


def test_build_rejects_an_unknown_grammar(tmp_path: Path) -> None:
    result = CliRunner().invoke(
        main,
        [
            *("build", "-l", "cpp", "-n", "lib", "--library-version", "1"),
            *("--grammar", "rust", str(tmp_path)),
        ],
    )
    assert result.exit_code == 2
    assert "Error: 'rust' is not a grammar of cpp (use cpp, c or objc)" in result.stderr


def test_build_rejects_a_plugin_without_definitions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    make_plugin_package(tmp_path / "reader", "reader", config='catalogs = ["java"]')
    monkeypatch.syspath_prepend(tmp_path)
    plugin = importlib.import_module("reader").Plugin()
    monkeypatch.delitem(sys.modules, "reader", raising=False)
    monkeypatch.setattr(cli_module, "load_plugin", lambda name: plugin)
    result = CliRunner().invoke(
        main,
        ["build", "-l", "go", "-n", "lib", "--library-version", "1", str(tmp_path)],
    )
    assert result.exit_code == 2
    assert (
        "Error: reader cannot build catalogs; it reads the java catalogs, "
        "so build them with -l java" in result.stderr
    )


def test_grammar_help() -> None:
    result = CliRunner().invoke(main, ["build", "--help"], terminal_width=200)
    assert (
        "Parse every file of the library with this grammar of the language "
        "(e.g. 'c' for C headers) instead of choosing one by file extension."
        in result.output
    )


def test_private_help() -> None:
    result = CliRunner().invoke(main, ["build", "--help"], terminal_width=200)
    assert (
        "--private PATTERN Report uses of private names matching this pattern, "
        "e.g. 'ssl._create_unverified_context'." in " ".join(result.output.split())
    )


def test_build_defaults_to_the_current_directory(isolated: Path) -> None:
    (isolated / "aead.go").write_text("package aead\nfunc Seal() {}\n")
    result = CliRunner().invoke(
        main,
        [
            *("build", "-l", "go", "-n", "x", "--library-version", "v1"),
            *("--library-prefix", "example.com/x/"),
        ],
    )
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["modules"] == {
        "example.com/x": {"version": "v1", "symbols": ["Seal"]}
    }


def test_build_requires_the_library_version(tmp_path: Path) -> None:
    result = CliRunner().invoke(main, ["build", "-l", "go", "-n", "x", str(tmp_path)])
    assert result.exit_code == 2
    assert "Missing option '--library-version'" in result.stderr


def test_library_version_help() -> None:
    result = CliRunner().invoke(main, ["build", "--help"], terminal_width=200)
    assert "Version of the library the catalog describes." in result.output


def test_build_reads_type_sources_and_selects_fields(tmp_path: Path) -> None:
    std = tmp_path / "std" / "io"
    std.mkdir(parents=True)
    (std / "io.go").write_text(
        "package io\ntype Writer interface {\n  Write(p []byte) (int, error)\n}\n"
    )
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "hash.go").write_text(
        'package hash\nimport "io"\ntype Hash interface {\n  io.Writer\n}\n'
        "type Opts struct {\n  Size int\n  Name string\n}\n"
    )
    result = CliRunner().invoke(
        main,
        [
            *("build", "-l", "go", "-n", "x", "--library-version", "1"),
            *("--library-prefix", "example.com/hash"),
            *("--types-from", str(tmp_path / "std")),
            *("--field", "example.com/hash.Opts.S*", str(tmp_path / "lib")),
        ],
    )
    assert result.exit_code == 0, result.output
    module = json.loads(result.stdout)["modules"]["example.com/hash"]
    assert module["symbols"] == ["Hash", "Hash.Write", "Opts", "Opts.Size"]
    assert f"parsing '{std / 'io.go'}'" in result.stderr


def test_build_type_source_must_exist(tmp_path: Path) -> None:
    result = CliRunner().invoke(
        main,
        [
            *("build", "-l", "go", "-n", "x", "--library-version", "1"),
            *("--types-from", str(tmp_path / "missing"), str(tmp_path)),
        ],
    )
    assert result.exit_code == 2
    assert "Directory" in result.stderr and "does not exist" in result.stderr


def test_type_source_and_field_help() -> None:
    result = CliRunner().invoke(main, ["build", "--help"], terminal_width=200)
    assert (
        "Read the types that the library's types extend from source code under "
        "this directory." in result.output
    )
    assert (
        "Report uses of fields matching this pattern, e.g. 'crypto/tls.Config.*'."
        in result.output
    )


def test_build_reports_unreadable_paths_and_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "a.h").write_text("int a_sha256(void);\n")
    locked = tmp_path / "locked"
    locked.mkdir()
    deny_listing(monkeypatch, locked)
    result = CliRunner().invoke(
        main,
        ["build", "-l", "cpp", "-n", "a", "--library-version", "1", str(tmp_path)],
    )
    assert result.exit_code == 1
    assert "a.h" in json.loads(result.stdout)["modules"]
    assert "could not read 1 path" in result.stderr
    assert f"cannot read '{locked}'\n" in result.stderr


def test_exclude_help() -> None:
    result = CliRunner().invoke(main, ["scan", "--help"], terminal_width=200)
    assert (
        "Skip files and directories matching this gitignore-like pattern.\n"
    ) in result.output


def test_the_summary_counts_unreadable_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directories = (tmp_path / "a", tmp_path / "b")
    for directory in directories:
        directory.mkdir()
    deny_listing(monkeypatch, *directories)
    result = CliRunner().invoke(main, ["scan", str(tmp_path)])
    assert result.exit_code == 1
    for directory in directories:
        assert f"cannot read '{directory}'\n" in result.stderr
    assert result.stderr.endswith("could not read 2 paths (see warnings above)\n")


MD5_SOURCE = 'package main\nimport "crypto/md5"\nfunc main() { md5.Sum(nil) }\n'


def git(*args: str, cwd: Path) -> str:
    result = subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@t", *args],
        cwd=cwd,
        check=True,
        capture_output=True,
    )
    return result.stdout.decode("ascii").strip()


@pytest.fixture
def github(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """
    A local stand-in for github.com: git fetches `https://github.com/o/r` and
    `git@github.com:o/r` from `<returned directory>/o/r`. It holds `o/r`,
    with `pkg/main.go` using MD5 on `main` and a tag `v1` one commit earlier.
    """
    monkeypatch.setenv("GIT_ALLOW_PROTOCOL", "file")
    monkeypatch.setattr(subprocess, "run", partial(subprocess.run, timeout=15))
    hosts = tmp_path / "github"
    config = tmp_path / "gitconfig"
    config.write_text(
        f'[url "{hosts.as_uri()}/"]\n'
        "\tinsteadOf = https://github.com/\n"
        "\tinsteadOf = git@github.com:\n"
    )
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(config))
    repo = hosts / "o" / "r"
    (repo / "pkg").mkdir(parents=True)
    git("init", "-q", "-b", "main", cwd=repo)
    (repo / "README").write_text("r\n")
    git("add", ".", cwd=repo)
    git("commit", "-q", "-m", "one", cwd=repo)
    git("tag", "v1", cwd=repo)
    (repo / "pkg" / "main.go").write_text(MD5_SOURCE)
    git("add", ".", cwd=repo)
    git("commit", "-q", "-m", "two", cwd=repo)
    return hosts


@pytest.fixture
def temporary(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The directory that temporary checkouts are created in."""
    directory = tmp_path / "tmp"
    directory.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(directory))
    return directory


def commit(github: Path, ref: str = "main") -> str:
    return git("rev-parse", ref, cwd=github / "o" / "r")


@pytest.mark.parametrize("spec", ["https://github.com/o/r", "git@github.com:o/r@main"])
def test_scan_a_remote_repository_with_permalinks(github: Path, spec: str) -> None:
    result = CliRunner().invoke(main, ["scan", "-l", "go", spec])
    assert result.exit_code == 0, result.output
    sha = commit(github)
    assert [(f["uri"], f["text"]) for f in json.loads(result.stdout)] == [
        (f"https://github.com/o/r/blob/{sha}/pkg/main.go#L3", "md5.Sum")
    ]


def test_scan_a_remote_repository_at_a_ref(github: Path) -> None:
    result = CliRunner().invoke(main, ["scan", "https://github.com/o/r@v1"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout) == []


def test_scan_logs_cloning_and_the_commit(github: Path) -> None:
    result = CliRunner().invoke(
        main, ["scan", "https://github.com/o/r", "https://github.com/o/r@main"]
    )
    assert result.exit_code == 0, result.output
    assert "cloning 'https://github.com/o/r'\n" in result.stderr
    assert "cloning 'https://github.com/o/r' at 'main'\n" in result.stderr
    assert f"scanning 'https://github.com/o/r' at {commit(github)}\n" in (result.stderr)


def test_scan_logs_fetching_everything_for_an_abbreviated_commit(
    github: Path,
) -> None:
    sha = commit(github, "v1")
    result = CliRunner().invoke(main, ["scan", f"https://github.com/o/r@{sha[:7]}"])
    assert result.exit_code == 0, result.output
    assert (
        f"cannot fetch '{sha[:7]}' alone; fetching the whole repository\n"
        in result.stderr
    )
    assert f"scanning 'https://github.com/o/r' at {sha}\n" in result.stderr


def test_scan_logs_remote_files_relative_to_the_repository(
    github: Path, tmp_path: Path
) -> None:
    local = tmp_path / "local.go"
    local.write_text(MD5_SOURCE)
    result = CliRunner().invoke(
        main, ["scan", "--no-cache", str(local), "https://github.com/o/r"]
    )
    assert result.exit_code == 0, result.output
    assert " - parsing 'pkg/main.go'\n" in result.stderr
    assert f" - parsing '{local}'\n" in result.stderr


def test_scan_mixes_local_and_remote_paths(github: Path, tmp_path: Path) -> None:
    local = tmp_path / "local.go"
    local.write_text(MD5_SOURCE)
    result = CliRunner().invoke(
        main, ["scan", str(local), "https://github.com/o/r", "--no-cache"]
    )
    assert result.exit_code == 0, result.output
    assert sorted(f["uri"] for f in json.loads(result.stdout)) == [
        f"{local.as_uri()}#L3",
        f"https://github.com/o/r/blob/{commit(github)}/pkg/main.go#L3",
    ]


def test_a_remote_repository_is_scanned_once(github: Path, temporary: Path) -> None:
    result = CliRunner().invoke(
        main,
        [
            "scan",
            "https://github.com/o/r",
            # The same repository and ref: not cloned again.
            "git@github.com:o/r",
            # The same commit: cloned, but not scanned again.
            "https://github.com/o/r@main",
        ],
    )
    assert result.exit_code == 0, result.output
    sha = commit(github)
    assert [f["uri"] for f in json.loads(result.stdout)] == [
        f"https://github.com/o/r/blob/{sha}/pkg/main.go#L3"
    ]
    assert result.stderr.count("cloning ") == 2
    assert result.stderr.count(f"scanning 'https://github.com/o/r' at {sha}\n") == 1
    assert list(temporary.iterdir()) == []


def test_scanning_only_remote_repositories_creates_no_cache(
    github: Path, isolated: Path
) -> None:
    result = CliRunner().invoke(main, ["scan", "https://github.com/o/r"])
    assert result.exit_code == 0, result.output
    assert not (isolated / "cryptogrep.db").exists()


def test_remote_files_are_never_cached(github: Path, tmp_path: Path) -> None:
    local = tmp_path / "local.go"
    local.write_text(MD5_SOURCE)
    arguments = ["scan", str(local), "https://github.com/o/r"]
    assert CliRunner().invoke(main, arguments).exit_code == 0
    result = CliRunner().invoke(main, arguments)
    assert result.exit_code == 0, result.output
    assert "using cached results for 'local.go'" in result.stderr
    assert "pkg/main.go'\n" in result.stderr
    assert "using cached results for 'pkg/main.go'" not in result.stderr


def test_nested_local_report_and_cache_logs(isolated: Path) -> None:
    source = isolated / "pkg" / "main.go"
    source.parent.mkdir()
    source.write_text(MD5_SOURCE)
    excluded = isolated / "pkg" / "testdata"
    excluded.mkdir()
    (excluded / "skip.go").write_text(MD5_SOURCE)
    args = ["report", "algorithms", "-a", "MD5", "--exclude", "pkg/testdata"]
    runner = CliRunner()
    cold = runner.invoke(main, args)
    assert cold.exit_code == 0, cold.output
    assert f"parsing '{source}'" in cold.stderr
    assert "pkg/main.go#L3" in cold.stdout
    assert "skip.go" not in cold.stdout
    warm = runner.invoke(main, args)
    assert warm.exit_code == 0, warm.output
    assert "using cached results for 'pkg/main.go'" in warm.stderr
    assert warm.stdout == cold.stdout


def test_reports_show_paths_relative_to_the_repository(github: Path) -> None:
    result = CliRunner().invoke(
        main, ["report", "algorithms", "-a", "MD5", "https://github.com/o/r"]
    )
    assert result.exit_code == 0, result.output
    assert "pkg/main.go#L3" in result.stdout
    assert "/pkg/main.go" not in result.stdout


@pytest.mark.parametrize("command", [["libraries"], ["algorithms"], ["operations"]])
def test_every_report_scans_remote_repositories(
    github: Path, command: list[str]
) -> None:
    result = CliRunner().invoke(main, ["report", *command, "https://github.com/o/r"])
    assert result.exit_code == 0, result.output
    assert "MD5" in result.stdout


@pytest.mark.parametrize(
    ("spec", "message"),
    [
        (
            "https://example.org/o/r",
            "'example.org' is not a supported Git host; "
            "use github.com, gitlab.com, bitbucket.org or codeberg.org",
        ),
        (
            "https://github.com/o/r/tree/main",
            "'https://github.com/o/r/tree/main' is not a repository URL",
        ),
    ],
)
def test_a_bad_remote_spec_is_a_usage_error(
    github: Path, isolated: Path, spec: str, message: str
) -> None:
    result = CliRunner().invoke(main, ["scan", "https://github.com/o/r", spec])
    assert result.exit_code == 2
    assert f"Error: {message}\n" in result.stderr
    assert "cloning" not in result.stderr
    assert not (isolated / "cryptogrep.db").exists()


@pytest.mark.skipif(os.name != "nt", reason="Windows drive paths")
def test_double_slash_after_drive_is_local(isolated: Path, github: Path) -> None:
    source = isolated / "a.go"
    source.write_text(MD5_SOURCE)
    path = source.as_posix().replace(":/", "://", 1)
    assert cli_module.PathOrRemote().convert(path, None, None) == source
    missing = path + ".missing"
    result = CliRunner().invoke(main, ["scan", "https://github.com/o/r", missing])
    assert result.exit_code == 2
    assert f"'{missing}' does not exist" in result.stderr
    assert "cloning" not in result.stderr
    assert not (isolated / "cryptogrep.db").exists()


def test_a_missing_local_path_fails_before_cloning(github: Path) -> None:
    result = CliRunner().invoke(main, ["scan", "https://github.com/o/r", "missing"])
    assert result.exit_code == 2
    assert "cloning" not in result.stderr


def test_a_failed_clone_is_an_error(github: Path, temporary: Path) -> None:
    result = CliRunner().invoke(
        main, ["scan", "https://github.com/o/r", "https://github.com/o/missing"]
    )
    assert result.exit_code == 1
    assert result.stderr.endswith(
        "Error: cannot clone 'https://github.com/o/missing'\n"
    )
    assert list(temporary.iterdir()) == []


def test_scanning_without_git_is_an_error(
    github: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    result = CliRunner().invoke(main, ["scan", "https://github.com/o/r"])
    assert result.exit_code == 1
    assert result.stderr.endswith("Error: failed to run git\n")


def test_checkouts_are_removed_after_a_scan(github: Path, temporary: Path) -> None:
    result = CliRunner().invoke(main, ["scan", "https://github.com/o/r"])
    assert result.exit_code == 0, result.output
    assert list(temporary.iterdir()) == []


def test_checkouts_are_removed_when_interrupted(
    github: Path, temporary: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def interrupt(*args: object, **kwargs: object) -> None:
        assert list(temporary.iterdir()) != []
        raise KeyboardInterrupt

    monkeypatch.setattr("cryptogrep.scanner.Scanner.scan", interrupt)
    result = CliRunner().invoke(main, ["scan", "https://github.com/o/r"])
    assert result.exit_code == 1
    assert list(temporary.iterdir()) == []


def test_checkouts_are_removed_when_fetch_is_interrupted(
    github: Path, temporary: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def interrupt(args: list[str], **kwargs: object) -> object:
        if "fetch" in args:
            assert list(temporary.iterdir())
            raise KeyboardInterrupt
        return DEFAULT

    run = Mock(wraps=subprocess.run, side_effect=interrupt)
    monkeypatch.setattr(subprocess, "run", run)
    result = CliRunner().invoke(main, ["scan", "https://github.com/o/r"])
    assert result.exit_code == 1
    assert "Aborted!" in result.stderr
    assert "Traceback" not in result.stderr
    assert result.stdout == ""
    assert list(temporary.iterdir()) == []


def test_windows_leaves_ctrl_c_to_python(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(cli_module, "signal", object())
    with pytest.raises(KeyboardInterrupt), exiting_on_termination():
        raise KeyboardInterrupt


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX signal handlers")
def test_signal_handlers_are_restored_and_ignored_signals_stay_ignored() -> None:
    previous = {
        signal.SIGTERM: signal.signal(signal.SIGTERM, signal.SIG_DFL),
        signal.SIGHUP: signal.signal(signal.SIGHUP, signal.SIG_IGN),
    }
    try:
        with exiting_on_termination():
            assert signal.getsignal(signal.SIGTERM) != signal.SIG_DFL
            assert signal.getsignal(signal.SIGHUP) == signal.SIG_IGN
        assert signal.getsignal(signal.SIGTERM) == signal.SIG_DFL
        assert signal.getsignal(signal.SIGHUP) == signal.SIG_IGN
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)


# How long a subprocess may take to start or to stop on a loaded machine.
PATIENCE = 120


def wait_for(path: Path) -> None:
    deadline = time.monotonic() + PATIENCE
    while not path.exists():
        assert time.monotonic() < deadline, f"'{path}' was not created"
        time.sleep(0.05)


def is_running(pid: int) -> bool:
    if os.name != "posix":
        raise RuntimeError("os.kill(pid, 0) can terminate a process on Windows")
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX signals and sh")
@pytest.mark.parametrize(
    ("signum", "status"),
    [
        (signal.SIGTERM, 128 + signal.SIGTERM),
        (signal.SIGHUP, 128 + signal.SIGHUP),
        # Ctrl-C: click prints "Aborted!" and exits with 1.
        (signal.SIGINT, 1),
    ]
    if os.name == "posix"
    else [],
)
def test_checkouts_are_removed_when_signalled_during_a_fetch(
    github: Path, tmp_path: Path, signum: signal.Signals, status: int
) -> None:
    # git, except that `git fetch` records its process ID and hangs for
    # longer than cryptogrep may take to stop.
    real_git = shutil.which("git")
    assert real_git is not None
    fetching = tmp_path / "fetching"
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    wrapper = bin_dir / "git"
    wrapper.write_text(
        "#!/bin/sh\n"
        'for arg; do if [ "$arg" = fetch ]; then\n'
        f'  echo $$ > "{fetching}.tmp"; mv "{fetching}.tmp" "{fetching}"\n'
        f"  exec sleep {3 * PATIENCE}\n"
        "fi; done\n"
        f'exec "{real_git}" "$@"\n'
    )
    wrapper.chmod(0o755)
    temporary = tmp_path / "tmp"
    temporary.mkdir()
    environment = {
        **os.environ,
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        "TMPDIR": str(temporary),
    }
    # Leaving the `with` closes the pipes, also after a timeout.
    with subprocess.Popen(
        [sys.executable, "-m", "cryptogrep", "scan", "https://github.com/o/r"],
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    ) as process:
        try:
            wait_for(fetching)
            assert list(temporary.iterdir()) != []
            # Only to cryptogrep, as `kill` does: git must be stopped by it.
            process.send_signal(signum)
            _, stderr = process.communicate(timeout=PATIENCE)
        finally:
            process.kill()
    assert process.returncode == status, stderr
    assert "Traceback" not in stderr
    assert list(temporary.iterdir()) == []
    assert not is_running(int(fetching.read_text()))


# `scan` says it in its own words (test_scan_help).
@pytest.mark.parametrize(
    "command",
    [
        ["report", "libraries"],
        ["report", "algorithms"],
        ["report", "operations"],
        ["report", "policy"],
    ],
)
def test_help_mentions_remote_repositories(command: list[str]) -> None:
    result = CliRunner().invoke(main, [*command, "--help"])
    assert result.exit_code == 0, result.output
    help_text = " ".join(result.output.split())
    assert (
        "PATHS (files, directories or remote Git repositories, default '.')"
        in help_text
    )


POLICIES = Path(__file__).parents[1] / "policies"
LEGACY = POLICIES / "legacy.json"
QUANTUM = POLICIES / "quantum-vulnerable.json"
POLICY_HELP = {
    "--policy PATH": "Check findings against the policy in this file.",
    "--only [violations|unknown]": "Only report findings with this policy status.",
    "--fail-on [violations|unknown]": (
        "Exit with status 3 if a finding has this policy status."
    ),
}


@pytest.mark.parametrize("command", [["scan"], ["report", "libraries"]])
def test_help_lists_the_policy_options(command: list[str]) -> None:
    result = CliRunner().invoke(main, [*command, "--help"], terminal_width=200)
    assert result.exit_code == 0, result.output
    for option, text in POLICY_HELP.items():
        assert any(
            line.split() == [*option.split(), *text.split()]
            for line in result.output.splitlines()
        ), option


def test_policy_missing_file() -> None:
    result = CliRunner().invoke(main, ["scan", "--policy", "nope.json", str(FIXTURE)])
    assert result.exit_code == 2
    assert result.output.endswith(
        "Error: Invalid value for '--policy': File 'nope.json' does not exist.\n"
    )


def test_policy_that_is_a_directory(tmp_path: Path) -> None:
    directory = tmp_path / "user's policies"
    directory.mkdir()
    result = CliRunner().invoke(
        main, ["scan", "--policy", str(directory), str(FIXTURE)]
    )
    assert result.exit_code == 2
    assert result.output.endswith(
        "Error: Invalid value for '--policy': "
        f"File {str(directory)!r} is a directory.\n"
    )


def test_policy_error_exits_1(isolated: Path, tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text('{"name": "x", "description": "D"}')
    project = tmp_path / "project"
    project.mkdir()
    shutil.copy(FIXTURE, project)
    result = CliRunner().invoke(main, ["scan", "--policy", str(bad), str(project)])
    assert result.exit_code == 1
    assert result.output.endswith(f"Error: '{bad}': missing 'rules'\n")
    assert list(isolated.iterdir()) == []


@pytest.mark.parametrize("option", ["--only", "--fail-on"])
def test_status_options_need_policy(option: str) -> None:
    result = CliRunner().invoke(main, ["scan", option, "violations", str(FIXTURE)])
    assert result.exit_code == 2
    assert result.output.endswith(f"Error: {option} needs --policy\n")


def scan_json(*arguments: str) -> tuple[int, list[dict[str, Any]], str]:
    result = CliRunner().invoke(main, ["scan", "--no-cache", *arguments])
    return result.exit_code, json.loads(result.stdout), result.stderr


def test_scan_with_policy_adds_policies_to_json() -> None:
    code, findings, _ = scan_json("--policy", str(LEGACY), str(FIXTURE))
    assert code == 0
    assert all(len(f["policies"]) == 1 for f in findings)
    [md5] = [f for f in findings if f["symbol"] == "Sum"]
    assert md5["policies"] == [
        {
            "policy": "legacy",
            "status": "violation",
            "rules": [
                {
                    "id": "BROKEN-HASH",
                    "message": "Broken hash function, never approved by NIST.",
                }
            ],
        }
    ]
    assert list(md5)[-2:] == ["classification", "policies"]


def test_scan_without_policy_is_unchanged() -> None:
    code, findings, _ = scan_json(str(FIXTURES))
    assert code == 0
    assert all("policies" not in f for f in findings)


def test_scan_puts_policies_after_symbol_when_unclassified(tmp_path: Path) -> None:
    catalogs = tmp_path / "catalogs" / "go"
    catalogs.mkdir(parents=True)
    (catalogs / "x.json").write_text(
        json.dumps(
            {
                "library": "x",
                "version": 3,
                "modules": {"crypto/md5": {"version": "1", "symbols": ["Sum"]}},
            }
        )
    )
    arguments = ["--catalog", str(tmp_path / "catalogs"), "--policy", str(LEGACY)]
    _, findings, _ = scan_json(*arguments, str(FIXTURE))
    [unclassified] = [f for f in findings if f["library"] == "x"]
    assert list(unclassified)[-2:] == ["symbol", "policies"]
    assert unclassified["policies"][0]["status"] == "unknown"


def test_only_violations() -> None:
    code, findings, _ = scan_json(
        "--policy", str(LEGACY), "--only", "violations", *OTHER_FIXTURES
    )
    assert code == 0
    assert [f["symbol"] for f in findings] == ["Sum"]


def test_only_unknown_and_violations() -> None:
    policy = ["--policy", str(LEGACY)]
    _, unknown, _ = scan_json(*policy, "--only", "unknown", str(FIXTURE))
    _, both, _ = scan_json(
        *policy, "--only", "unknown", "--only", "violations", str(FIXTURE)
    )
    _, everything, _ = scan_json(*policy, str(FIXTURE))
    symbols = {f["symbol"] for f in unknown}
    assert "NewGCM" in symbols and "Sum" not in symbols
    assert {f["symbol"] for f in both} == symbols | {"Sum"}
    assert len(both) < len(everything)


def test_fail_on_violations_exits_3() -> None:
    code, findings, stderr = scan_json(
        "--policy", str(LEGACY), "--fail-on", "violations", *OTHER_FIXTURES
    )
    assert code == 3
    assert len(findings) > 1
    assert stderr.endswith("1 finding violates policies\n")


def test_fail_on_counts_findings_that_only_hides() -> None:
    code, findings, stderr = scan_json(
        "--policy",
        str(LEGACY),
        "--only",
        "unknown",
        "--fail-on",
        "violations",
        *OTHER_FIXTURES,
    )
    assert code == 3
    assert all(f["symbol"] != "Sum" for f in findings)
    assert stderr.endswith("1 finding violates policies\n")


def test_fail_on_unknown_summary() -> None:
    code, _, stderr = scan_json(
        "--policy",
        str(LEGACY),
        "--fail-on",
        "unknown",
        "--fail-on",
        "violations",
        str(FIXTURE),
    )
    assert code == 3
    # In Seal, where the block is a parameter: NewGCM and Seal on its value.
    # The parameter's type, cipher.Block, is only named: never undecided.
    assert stderr.endswith(
        "1 finding violates policies\n2 findings have an unknown policy status\n"
    )


def test_fail_on_and_unreadable_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = 'package main\nimport "crypto/md5"\nfunc main() { md5.Sum(nil) }\n'
    (tmp_path / "a.go").write_text(source)
    locked = tmp_path / "locked"
    locked.mkdir()
    deny_listing(monkeypatch, locked)
    code, _, stderr = scan_json(
        "--policy", str(LEGACY), "--fail-on", "violations", str(tmp_path)
    )
    assert code == 3
    assert stderr.endswith(
        "could not read 1 path (see warnings above)\n1 finding violates policies\n"
    )
    assert f"cannot read '{locked}'\n" in stderr


def test_fail_on_without_matches_exits_0() -> None:
    code, _, stderr = scan_json(
        "--policy",
        str(POLICIES / "ecc-128.json"),
        "--fail-on",
        "violations",
        str(FIXTURE),
    )
    assert code == 0
    assert "polic" not in stderr


def test_two_policies_with_the_same_name_fail() -> None:
    result = CliRunner().invoke(
        main, ["scan", "--policy", str(LEGACY), "--policy", str(LEGACY), str(FIXTURE)]
    )
    assert result.exit_code == 1
    assert result.output.endswith(
        f"Error: '{LEGACY}': name: another policy is also named 'legacy'\n"
    )


def test_scan_with_two_policies_lists_both() -> None:
    _, findings, _ = scan_json(
        "--policy",
        str(LEGACY),
        "--policy",
        str(QUANTUM),
        "--only",
        "violations",
        *OTHER_FIXTURES,
    )
    assert findings
    for finding in findings:
        assert [p["policy"] for p in finding["policies"]] == [
            "legacy",
            "quantum-vulnerable",
        ]


@pytest.mark.parametrize(
    "command",
    [["libraries"], ["algorithms"], ["operations"]],
)
def test_reports_take_the_policy_options(command: list[str]) -> None:
    result = CliRunner().invoke(
        main,
        [
            "report",
            *command,
            "--no-cache",
            "--policy",
            str(LEGACY),
            "--fail-on",
            "violations",
            *OTHER_FIXTURES,
        ],
    )
    assert result.exit_code == 3
    assert result.stderr.endswith("1 finding violates policies\n")


def test_report_libraries_with_legacy_flags_only_md5() -> None:
    result = CliRunner().invoke(
        main,
        ["report", "libraries", "--no-cache", "--policy", str(LEGACY), *OTHER_FIXTURES],
        color=True,
    )
    assert result.exit_code == 0, result.output
    flagged = [line for line in result.stdout.splitlines() if "💥" in line]
    assert len(flagged) == 1
    assert flagged[0].startswith("| \x1b[31mMD5 ")


@pytest.mark.parametrize(
    "command",
    [["libraries"], ["algorithms"], ["operations"]],
)
def test_reports_without_policy_are_unchanged(command: list[str]) -> None:
    def report(*options: str) -> str:
        result = CliRunner().invoke(
            main,
            ["report", *command, "--no-cache", *options, *OTHER_FIXTURES],
            color=True,
        )
        assert result.exit_code == 0, result.output
        return result.stdout

    plain = report()
    assert "💥" not in plain
    assert report("--policy", str(POLICIES / "ecc-128.json")) == plain
    assert report("--policy", str(LEGACY)) != plain


def test_report_operation_with_legacy_flags_the_md5_row() -> None:
    result = CliRunner().invoke(
        main,
        [
            "report",
            "operations",
            "--no-cache",
            "--policy",
            str(LEGACY),
            *OTHER_FIXTURES,
        ],
        color=True,
    )
    assert "\x1b[31m\n  hash\x1b[0m (Matches by location) 💥\n" in result.stdout
    flagged = [line for line in result.stdout.splitlines() if line.endswith("💥")]
    assert len(flagged) == 2  # the title and the MD5 row
    assert "MD5" in flagged[1]


def test_report_policy_needs_policy() -> None:
    result = CliRunner().invoke(main, ["report", "policy", str(FIXTURE)])
    assert result.exit_code == 2
    assert result.output.endswith("Error: report policy needs --policy\n")


def test_report_policy_on_fixtures() -> None:
    result = CliRunner().invoke(
        main,
        ["report", "policy", "--no-cache", "--policy", str(LEGACY), *OTHER_FIXTURES],
    )
    assert result.exit_code == 0, result.output
    assert result.stdout.startswith("\n  legacy: BROKEN-HASH (Policy violations)\n+")
    assert "never approved by NIST" not in result.stdout
    assert (
        "| go/stdlib.go#L23          | Sum                               | MD5 "
        in result.stdout
    )
    assert "\n  legacy (Unknown)\n" in result.stdout
    assert "family: selected-by-argument" not in result.stdout
    # aes.NewCipher(key): a key length known only at run time is no evidence.
    assert "go/stdlib.go#L14" not in result.stdout


def test_report_policy_only_violations_with_several_policies() -> None:
    args = ["report", "policy", "--no-cache", "--policy", str(LEGACY)]
    args += ["--policy", str(QUANTUM), *OTHER_FIXTURES]
    default = CliRunner().invoke(main, args)
    assert default.exit_code == 0, default.output
    assert "\n  quantum-vulnerable (Unknown)\n" in default.stdout
    assert "(Policy violations)" in default.stdout
    only = CliRunner().invoke(main, [*args[:-1], "--only", "violations", args[-1]])
    assert only.exit_code == 0, only.output
    assert "(Unknown)" not in only.stdout
    assert "legacy: BROKEN-HASH (Policy violations)" in only.stdout
    unknown = CliRunner().invoke(main, [*args[:-1], "--only", "unknown", args[-1]])
    assert unknown.exit_code == 0, unknown.output
    assert "(Unknown)" in unknown.stdout
    assert "Policy violations" not in unknown.stdout


def test_report_policy_only_violations_hides_undecided_of_another_policy(
    tmp_path: Path,
) -> None:
    # cipher.NewGCM(block) violates `a` and is undecided under `b`.
    def policy(name: str, when: dict[str, Any]) -> str:
        path = tmp_path / f"{name}.json"
        rule = {"id": "R", "message": "m", "when": when}
        path.write_text(json.dumps({"name": name, "description": "d", "rules": [rule]}))
        return str(path)

    a = policy("a", {"symbol": "NewGCM"})
    b = policy("b", {"family": "AES"})
    args = ["report", "policy", "--no-cache", "--policy", a, "--policy", b]
    default = CliRunner().invoke(main, [*args, str(FIXTURE)])
    assert default.exit_code == 0, default.output
    assert "\n  a: R (Policy violations)\n" in default.stdout
    assert "\n  b (Unknown)\n" in default.stdout
    only = CliRunner().invoke(main, [*args, "--only", "violations", str(FIXTURE)])
    assert only.exit_code == 0, only.output
    assert "\n  a: R (Policy violations)\n" in only.stdout
    assert "(Unknown)" not in only.stdout


def test_report_policy_only_violations() -> None:
    result = CliRunner().invoke(
        main,
        [
            "report",
            "policy",
            "--no-cache",
            "--policy",
            str(LEGACY),
            "--only",
            "violations",
            *OTHER_FIXTURES,
        ],
    )
    assert result.exit_code == 0, result.output
    assert "(Unknown)" not in result.stdout
    assert "BROKEN-HASH" in result.stdout


# CycloneDX CBOM

POLICIES_GO = FIXTURES / "go" / "policies.go"


def scan_cbom(*arguments: str) -> tuple[int, dict[str, Any], str]:
    result = CliRunner().invoke(
        main, ["scan", "--no-cache", "--format", "cbom", *arguments]
    )
    document = json.loads(result.stdout)
    validate_cbom(document)
    return result.exit_code, document, result.stderr


def occurrences(document: dict[str, Any]) -> set[str]:
    return {
        occurrence["location"]
        for component in document["components"]
        for occurrence in component.get("evidence", {}).get("occurrences", [])
    }


def test_scan_prints_a_cbom() -> None:
    result = CliRunner().invoke(
        main, ["scan", "--no-cache", "--format", "cbom", str(POLICIES_GO)]
    )
    assert result.exit_code == 0, result.output
    assert result.stdout.startswith('{\n    "bomFormat": "CycloneDX",\n')
    document = json.loads(result.stdout)
    validate_cbom(document)
    assert document["specVersion"] == "1.7"
    assert re.fullmatch(r"urn:uuid:[0-9a-f-]{36}", document["serialNumber"])
    (tool,) = document["metadata"]["tools"]["components"]
    assert tool == {"type": "application", "name": "cryptogrep", "version": __version__}
    _, findings, _ = scan_json(str(POLICIES_GO))
    assert occurrences(document) == {
        f["uri"]
        for f in findings
        if f.get("classification", {}).get("asset_type") in cbom.ASSET_TYPES
    }


def test_each_cbom_has_its_own_serial_number() -> None:
    _, first, _ = scan_cbom(str(FIXTURE))
    _, second, _ = scan_cbom(str(FIXTURE))
    assert first["serialNumber"] != second["serialNumber"]
    assert first["components"] == second["components"]


def test_json_is_the_default_format() -> None:
    default = CliRunner().invoke(main, ["scan", "--no-cache", str(FIXTURE)])
    explicit = CliRunner().invoke(
        main, ["scan", "--no-cache", "--format", "json", str(FIXTURE)]
    )
    assert default.exit_code == explicit.exit_code == 0
    assert default.stdout == explicit.stdout


def test_an_unknown_format_is_a_usage_error() -> None:
    result = CliRunner().invoke(main, ["scan", "--format", "xml", str(FIXTURE)])
    assert result.exit_code == 2
    assert "'xml' is not one of 'json', 'cbom', 'sarif'" in result.stderr


def test_only_filters_the_cbom() -> None:
    _, everything, _ = scan_cbom("--policy", str(LEGACY), *OTHER_FIXTURES)
    _, violations, _ = scan_cbom(
        "--policy", str(LEGACY), "--only", "violations", *OTHER_FIXTURES
    )
    _, flagged, _ = scan_json(
        "--policy", str(LEGACY), "--only", "violations", *OTHER_FIXTURES
    )
    assert occurrences(violations) == {f["uri"] for f in flagged}
    assert occurrences(violations) < occurrences(everything)


def test_fail_on_sets_the_exit_status_of_a_cbom() -> None:
    code, document, stderr = scan_cbom(
        "--policy", str(LEGACY), "--fail-on", "violations", *OTHER_FIXTURES
    )
    assert code == 3
    assert document["components"]
    assert stderr.endswith("1 finding violates policies\n")


def test_a_cbom_of_a_remote_repository_has_permalinks(github: Path) -> None:
    code, document, _ = scan_cbom("https://github.com/o/r")
    assert code == 0
    assert occurrences(document) == {
        f"https://github.com/o/r/blob/{commit(github)}/pkg/main.go#L3"
    }


# SARIF


def scan_sarif(*arguments: str) -> tuple[int, dict[str, Any], str]:
    result = CliRunner().invoke(
        main, ["scan", "--no-cache", "--format", "sarif", *arguments]
    )
    log = json.loads(result.stdout)
    validate_sarif(log)
    return result.exit_code, log, result.stderr


def sarif_results(log: dict[str, Any]) -> list[tuple[str, str, str]]:
    """Each result's rule, level and file URI with its first line."""
    found: list[tuple[str, str, str]] = []
    for result in log["runs"][0]["results"]:
        physical = result["locations"][0]["physicalLocation"]
        uri = physical["artifactLocation"]["uri"]
        line = physical["region"]["startLine"]
        found.append((result["ruleId"], result["level"], f"{uri}#L{line}"))
    return found


@pytest.fixture
def in_fixtures(monkeypatch: pytest.MonkeyPatch) -> None:
    """Runs in the fixtures' directory, which GitHub needs SARIF files under."""
    monkeypatch.chdir(FIXTURES)


def test_scan_prints_sarif(in_fixtures: None) -> None:
    result = CliRunner().invoke(
        main, ["scan", "--no-cache", "--format", "sarif", str(POLICIES_GO)]
    )
    assert result.exit_code == 0, result.output
    assert result.stdout.startswith('{\n    "$schema": ')
    log = json.loads(result.stdout)
    validate_sarif(log)
    (run,) = log["runs"]
    assert run["tool"]["driver"]["semanticVersion"] == __version__
    assert run["invocations"][0]["workingDirectory"]["uri"] == FIXTURES.as_uri() + "/"
    _, findings, _ = scan_json(str(POLICIES_GO))
    assert sarif_results(log) == [
        ("crypto-use", "note", re.sub(r"-L[0-9]+$", "", f["uri"])) for f in findings
    ]


def test_sarif_with_policies(in_fixtures: None) -> None:
    code, log, _ = scan_sarif(
        "--policy", str(LEGACY), "--policy", str(QUANTUM), str(POLICIES_GO)
    )
    assert code == 0
    rules = [rule["id"] for rule in log["runs"][0]["tool"]["driver"]["rules"]]
    assert rules[0] == "legacy/LOW-STRENGTH"
    assert rules[-2:] == [
        "quantum-vulnerable/QUANTUM-VULNERABLE",
        "quantum-vulnerable/unknown",
    ]
    _, findings, _ = scan_json(
        "--policy", str(LEGACY), "--policy", str(QUANTUM), str(POLICIES_GO)
    )
    expected = []
    for f in findings:
        for policy in f["policies"]:
            name, status = policy["policy"], policy["status"]
            at = re.sub(r"-L[0-9]+$", "", f["uri"])
            if status == "violation":
                expected += [
                    (f"{name}/{r['id']}", "error", at) for r in policy["rules"]
                ]
            elif status == "unknown":
                expected.append((f"{name}/unknown", "note", at))
    assert sarif_results(log) == expected
    assert {level for _, level, _ in expected} == {"error", "note"}


def test_only_violations_leaves_out_unknown_sarif_results(in_fixtures: None) -> None:
    _, everything, _ = scan_sarif("--policy", str(LEGACY), str(POLICIES_GO))
    _, violations, _ = scan_sarif(
        "--policy", str(LEGACY), "--only", "violations", str(POLICIES_GO)
    )
    assert sarif_results(violations) == [
        r for r in sarif_results(everything) if r[0] != "legacy/unknown"
    ]
    assert len(sarif_results(violations)) < len(sarif_results(everything))


def test_fail_on_prints_the_whole_sarif_log(in_fixtures: None) -> None:
    code, log, stderr = scan_sarif(
        "--policy", str(LEGACY), "--fail-on", "violations", str(POLICIES_GO)
    )
    _, complete, _ = scan_sarif("--policy", str(LEGACY), str(POLICIES_GO))
    assert code == 3
    assert log["runs"][0]["results"] == complete["runs"][0]["results"]
    assert "violate policies" in stderr


def test_sarif_of_a_remote_repository(github: Path) -> None:
    code, log, _ = scan_sarif("https://github.com/o/r")
    assert code == 0
    (run,) = log["runs"]
    assert sarif_results(log) == [("crypto-use", "note", "pkg/main.go#L3")]
    assert run["originalUriBaseIds"] == {
        "REPO1": {"uri": f"https://github.com/o/r/blob/{commit(github)}/"}
    }


def test_scan_help() -> None:
    result = CliRunner().invoke(main, ["scan", "--help"])
    assert result.exit_code == 0, result.output
    text = " ".join(result.output.split())
    assert (
        "Scan files, directories or remote Git repositories (default '.') and "
        "print findings as JSON, as a CycloneDX CBOM, or as SARIF." in text
    )
    assert (
        "--format [json|cbom|sarif] Output format: json (default), cbom "
        "(CycloneDX 1.7) or sarif (SARIF 2.1.0)." in text
    )


@pytest.mark.parametrize(
    ("ignore", "count"), [([], 2), (["^P-256$"], 0), (["^EC-P-256$"], 2)]
)
def test_ignore_uses_displayed_curve_name(
    tmp_path: Path, ignore: list[str], count: int
) -> None:
    path = tmp_path / "key.py"
    path.write_text(
        "from cryptography.hazmat.primitives.asymmetric import ec\n"
        "key = ec.generate_private_key(ec.SECP256R1())\n"
    )
    policy = FIXTURES.parents[1] / "policies/quantum-vulnerable.json"
    args = [
        "scan",
        "--no-cache",
        "-l",
        "python",
        "--policy",
        str(policy),
        "--fail-on",
        "violations",
    ]
    if ignore:
        args.extend(["--ignore-algorithms", *ignore])
    result = CliRunner().invoke(main, [*args, "--format", "json", str(path)])
    assert result.exit_code == (3 if count else 0), result.output
    rows = json.loads(result.stdout)
    assert len(rows) == count
    for row in rows:
        assert row["policies"][0]["status"] == "violation"
        assert row["classification"]["key_bits"] == 256
        assert row["classification"]["security_bits"] == 128
    if count:
        assert rows[0]["classification"]["algorithm"] == "EC"
    for fmt in ("cbom", "sarif"):
        result = CliRunner().invoke(main, [*args, "--format", fmt, str(path)])
        assert result.exit_code == (3 if count else 0), result.output
        document = json.loads(result.stdout)
        if fmt == "sarif":
            messages = [r["message"]["text"] for r in document["runs"][0]["results"]]
            assert len(messages) == count
            for message in messages:
                assert "P-256" in message and "EC-P-256" not in message
        else:
            names = [c["name"] for c in document.get("components", [])]
            assert ("P-256" in names) == bool(count)
            assert "EC-P-256" not in names


def test_des_receiver_policy(tmp_path: Path) -> None:
    path = tmp_path / "block.go"
    block = (
        'package sample\nimport "crypto/des"\n'
        "func encrypt(key, text []byte) {\n"
        "    b, _ := des.NewCipher(key)\n"
        "    b.Encrypt(text, text)\n"
        "}\n"
    )
    path.write_text(block)
    policy = tmp_path / "length.json"
    policy.write_text(
        json.dumps(
            {
                "name": "size",
                "description": "Check the encryption key.",
                "rules": [
                    {
                        "id": "SHORT",
                        "message": "Short key.",
                        "when": {"operation": "encrypt", "key_bits": {"lt": 64}},
                    }
                ],
            }
        )
    )
    code, rows, _ = scan_json(
        "--policy", str(policy), "--fail-on", "violations", str(path)
    )
    assert code == 3
    assert [(r["symbol"], r["policies"][0]["status"]) for r in rows] == [
        ("NewCipher", "ok"),
        ("Block.Encrypt", "violation"),
    ]
    for row in rows:
        c = row["classification"]
        assert c["key_bits"] == c["security_bits"] == 56


def test_des_cbc_receiver_strength(tmp_path: Path) -> None:
    path = tmp_path / "use.go"
    path.write_text(
        'package sample\nimport "crypto/des"\nimport "crypto/cipher"\n'
        "func encrypt(key, iv, text []byte) {\n"
        "    b, _ := des.NewCipher(key)\n"
        "    b.Encrypt(text, text)\n"
        "    c := cipher.NewCBCEncrypter(b, iv)\n"
        "    c.CryptBlocks(text, text)\n"
        "}\n"
    )
    code, rows, _ = scan_json("--policy", str(LEGACY), str(path))
    assert code == 0
    assert [row["symbol"] for row in rows] == [
        "NewCipher",
        "Block.Encrypt",
        "NewCBCEncrypter",
        "BlockMode.CryptBlocks",
    ]
    for row in rows:
        c = row["classification"]
        assert c["key_bits"] == c["security_bits"] == 56
        rules = {rule["id"] for rule in row["policies"][0]["rules"]}
        assert {"LOW-STRENGTH", "BROKEN-CIPHER"} <= rules


def test_lms_verification_has_an_unknown_key_length(tmp_path: Path) -> None:
    policy = tmp_path / "length.json"
    policy.write_text(
        json.dumps(
            {
                "name": "size",
                "description": "Check the verification key.",
                "rules": [
                    {
                        "id": "SHORT",
                        "message": "Short key.",
                        "flag_unknown": True,
                        "when": {
                            "algorithm": "LMS",
                            "operation": "verify",
                            "key_bits": {"lt": 256},
                        },
                    }
                ],
            }
        )
    )
    code, rows, _ = scan_json(
        "--policy",
        str(policy),
        "--fail-on",
        "unknown",
        str(FIXTURES / "cpp/mbedtls_v4.c"),
    )
    assert code == 3
    (verify,) = [row for row in rows if row["symbol"] == "mbedtls_lms_verify"]
    assert verify["classification"]["key_bits"] == {"unknown": "not-stated"}
    assert verify["policies"][0]["status"] == "unknown"


@pytest.mark.parametrize(
    ("fixture", "symbol", "lines"),
    [
        ("swift/security.swift", "SecPadding.PKCS1SHA256", ["L46", "L47", "L48"]),
        ("cpp/apple.m", "kSecPaddingPKCS1SHA256", ["L33"]),
    ],
)
def test_padding_alternatives_preserve_key_length_reason(
    fixture: str, symbol: str, lines: list[str]
) -> None:
    code, rows, _ = scan_json(str(FIXTURES / fixture))
    assert code == 0
    padding = [row for row in rows if row["symbol"] == symbol]
    assert [row["uri"].split("#")[-1] for row in padding] == lines
    for row in padding:
        c = row["classification"]
        assert c["algorithm"] == ["ECDSA", "RSASSA-PKCS1"]
        assert c["key_bits"] == {"unknown": "set-elsewhere"}


@pytest.mark.parametrize("flag_unknown", [True, False])
def test_aes_type_and_constructor(
    tmp_path: Path, flag_unknown: bool, in_fixtures: None
) -> None:
    policy = tmp_path / "aes.json"
    policy.write_text(
        json.dumps(
            {
                "name": "size",
                "description": "Check AES keys.",
                "flag_unknown": flag_unknown,
                "rules": [
                    {
                        "id": "SHORT",
                        "message": "Short key.",
                        "when": {"algorithm": "AES", "key_bits": {"lt": 256}},
                    }
                ],
            }
        )
    )
    source = FIXTURES / "python/report_aes.py"
    args = ["--policy", str(policy), "--fail-on", "unknown"]
    bare = tmp_path / "bare.py"
    bare.write_text("\n".join(source.read_text().splitlines()[:3]))
    assert scan_json(*args, str(bare))[0] == 0
    code, rows, _ = scan_json(*args, str(source))
    assert code == (3 if flag_unknown else 0)
    assert [(r["symbol"], r["policies"][0]["status"]) for r in rows] == [
        ("AES", "ok"),
        ("AES", "unknown" if flag_unknown else "ok"),
    ]
    assert "operation" not in rows[0]["classification"]
    assert rows[1]["classification"]["operation"] == "configure"
    code, log, _ = scan_sarif(*args, str(source))
    assert code == (3 if flag_unknown else 0)
    assert sarif_results(log) == (
        [("size/unknown", "warning", f"{source.as_uri()}#L7")] if flag_unknown else []
    )
    result = CliRunner().invoke(
        main, ["report", "policy", "--no-cache", *args, str(source)]
    )
    assert result.exit_code == code
    assert "report_aes.py#L3" not in result.stdout
    assert ("report_aes.py#L7" in result.stdout) == flag_unknown
    assert ("configure" in result.stdout) == flag_unknown


def test_operation_filter_uses_reference_label() -> None:
    path = FIXTURES / "go/report_sites.go"
    for operation, lines in [("reference", [12, 17, 17, 20, 21, 24]), ("hash", [25])]:
        result = CliRunner().invoke(
            main,
            [
                "report",
                "operations",
                "--no-cache",
                "--operation",
                operation,
                str(path),
            ],
        )
        assert result.exit_code == 0
        assert re.findall(r"report_sites.go#L(\d+)", result.stdout) == list(
            map(str, lines)
        )


@pytest.mark.parametrize(
    ("command", "options", "shown", "violations"),
    [
        ("algorithms", [], 2, 2),
        ("algorithms", ["--algorithm", "P-256"], 2, 2),
        ("algorithms", ["--algorithm", "RSA"], 0, 2),
        ("algorithms", ["--ignore-algorithms", "^P-256$"], 0, 0),
        ("algorithms", ["--ignore-algorithms", "^EC-P-256$"], 2, 2),
        ("algorithms", ["--only", "unknown"], 0, 2),
        ("operations", ["--operation", "generate-*"], 1, 2),
        ("operations", ["--operation", "sign"], 0, 2),
    ],
)
def test_report_curve_filters(
    tmp_path: Path, command: str, options: list[str], shown: int, violations: int
) -> None:
    path = tmp_path / "key.py"
    path.write_text(
        "from cryptography.hazmat.primitives.asymmetric import ec\n"
        "key = ec.generate_private_key(ec.SECP256R1())\n"
    )
    args = ["--no-cache", "--policy", str(QUANTUM), "--fail-on", "violations"]
    result = CliRunner().invoke(main, ["report", command, *args, *options, str(path)])
    assert result.exit_code == (3 if violations else 0), result.output
    assert ("2 findings violate policies" in result.stderr) == bool(violations)
    assert result.stdout.count("key.py#L2") == shown
    assert result.stdout.count("|      256 | 💥") == shown
    if not shown:
        assert result.stdout == "\n"
    elif command == "algorithms":
        assert result.stdout.count("P-256 (Matches by location) 💥") == 1
        assert "generate_private_key | generate-key" in result.stdout
        assert "SECP256R1            | reference" in result.stdout
    else:
        assert "generate_private_key | P-256" in result.stdout


def test_unknown_algorithm_filters() -> None:
    path = str(FIXTURES / "go/report_signer.go")
    args = ["--policy", str(QUANTUM), "--fail-on", "unknown"]
    code, rows, _ = scan_json(*args, path)
    assert code == 3
    assert [(r["symbol"], r["policies"][0]["status"]) for r in rows] == [
        ("ParseRawPrivateKey", "unknown"),
        ("NewSignerFromKey", "unknown"),
        ("Signer.Sign", "unknown"),
        ("Reader", "ok"),
        ("ConstantTimeCompare", "ok"),
    ]
    assert "algorithm" not in rows[-1]["classification"]
    ignore = ["--ignore-algorithms", "^Unknown$"]
    code, kept, _ = scan_json(*args, *ignore, path)
    assert code == 0
    assert kept == rows[3:]
    runner = CliRunner()
    command = ["report", "algorithms", "--no-cache", *args, "--algorithm"]
    for pattern in ("Unknown", "Unk*"):
        result = runner.invoke(main, [*command, pattern, path])
        assert result.exit_code == 3
        assert result.stderr.endswith("3 findings have an unknown policy status\n")
        assert re.findall(r"report_signer.go#L(\d+)", result.stdout) == [
            "11",
            "12",
            "13",
        ]
    empty = runner.invoke(main, [*command, "Unknown", *ignore, path])
    assert (empty.exit_code, empty.stdout) == (0, "\n")
    policy = runner.invoke(main, ["report", "policy", "--no-cache", *args, path])
    assert policy.exit_code == 3
    assert policy.stdout.count("| Unknown   |") == 3
    assert "ConstantTimeCompare" not in policy.stdout


def test_unknown_exclusion_applies_to_sarif_and_cbom(in_fixtures: None) -> None:
    path = FIXTURES / "go/report_signer.go"
    args = ["--ignore-algorithms", "^Unknown$", str(path)]
    code, log, _ = scan_sarif(*args)
    assert code == 0
    assert [r["message"]["text"] for r in log["runs"][0]["results"]] == [
        "OS-RNG (RNG, reference).",
        "utility (compare).",
    ]
    code, document, _ = scan_cbom(*args)
    assert code == 0
    assert [c["name"] for c in document["components"]] == ["crypto", "OS-RNG"]


@pytest.mark.parametrize(
    ("options", "calls"),
    [
        ([], 5),
        (["--only", "unknown"], 3),
        (["--ignore-algorithms", "^Unknown$"], 2),
        (["--ignore-algorithms", "^utility$"], 5),
        (["--ignore-algorithms", "^Unknown$", "--only", "unknown"], 0),
    ],
)
def test_library_calls_after_filtering(options: list[str], calls: int) -> None:
    path = str(FIXTURES / "go/report_signer.go")
    args = ["--policy", str(QUANTUM), *options, path]
    code, rows, _ = scan_json(*args)
    result = CliRunner().invoke(main, ["report", "libraries", "--no-cache", *args])
    assert result.exit_code == code == 0
    assert (
        sum(map(int, re.findall(r"\| +(\d+) \|(?: 💥)?$", result.stdout, re.M)))
        == len(rows)
        == calls
    )


def test_missing_algorithm_is_not_a_filter_target(tmp_path: Path) -> None:
    catalogs = tmp_path / "catalogs/go"
    catalogs.mkdir(parents=True)
    symbols = {"crypto/subtle": {"version": "1", "symbols": ["ConstantTimeCompare"]}}
    (catalogs / "x.json").write_text(
        json.dumps({"library": "x", "version": 3, "modules": symbols})
    )
    path = str(FIXTURES / "go/report_signer.go")
    args = [
        "--catalog",
        str(catalogs.parent),
        "--policy",
        str(QUANTUM),
        "--fail-on",
        "unknown",
        "--ignore-algorithms",
        ".*",
    ]
    code, rows, _ = scan_json(*args, path)
    assert code == 3
    helper, unclassified = rows
    assert helper["classification"] == {"asset_type": "utility", "operation": "compare"}
    assert helper["policies"][0]["status"] == "ok"
    assert "classification" not in unclassified
    assert unclassified["policies"][0]["status"] == "unknown"
    for command in ("algorithms", "libraries", "policy"):
        result = CliRunner().invoke(
            main, ["report", command, "--no-cache", *args, path]
        )
        assert result.exit_code == 3
        assert result.stderr.endswith("1 finding has an unknown policy status\n")
        if command == "algorithms":
            assert result.stdout == "\n"
        elif command == "libraries":
            assert "|           | compare   |          |     1 |" in result.stdout
            assert "|           |           |          |     1 |" in result.stdout
        else:
            assert result.stdout.count("ConstantTimeCompare") == 1
            assert (
                "ConstantTimeCompare |           |           |          |"
                in result.stdout
            )


@pytest.mark.parametrize(
    ("ignore", "count"), [([], 2), (["^Unknown$"], 2), (["^P-256$"], 0)]
)
def test_android_curve_configuration_filters(
    tmp_path: Path, ignore: list[str], count: int
) -> None:
    policy = tmp_path / "curve.json"
    rule = {
        "id": "P256",
        "message": "P-256 configured",
        "when": {"curve": "P-256", "operation": "configure"},
    }
    policy.write_text(
        json.dumps(
            {"name": "curve", "description": "Curve configuration", "rules": [rule]}
        )
    )
    args = ["--policy", str(policy), "--fail-on", "violations"]
    if ignore:
        args.extend(["--ignore-algorithms", *ignore])
    args.extend(
        str(FIXTURES / path) for path in ("java/Android.java", "kotlin/Android.kt")
    )
    expected_exit = 3 if count else 0
    code, rows, _ = scan_json(*args)
    assert code == expected_exit
    violations = [r for r in rows if r["policies"][0]["status"] == "violation"]
    assert len(violations) == count
    symbol = "KeyGenParameterSpec.Builder.setAlgorithmParameterSpec"
    for row in violations:
        assert row["symbol"] == symbol
        facts = row["classification"]
        assert facts["algorithm"] == {"unknown": "set-elsewhere"}
        assert (facts["curve"], facts["operation"], facts["key_bits"]) == (
            "P-256",
            "configure",
            256,
        )
    for command in (
        ["policy", "--only", "violations"],
        ["algorithms", "--algorithm", "P-256"],
        ["algorithms", "--algorithm", "Unknown"],
    ):
        result = CliRunner().invoke(main, ["report", *command, "--no-cache", *args])
        assert result.exit_code == expected_exit
        assert ("2 findings violate policies" in result.stderr) == bool(count)
        shown = count if command[-1] != "Unknown" else 0
        assert result.stdout.count(symbol) == shown
        if command[0] == "policy":
            assert result.stdout.count("| P-256     | configure |      256 |") == count
        if command[-1] == "P-256":
            assert result.stdout.count("ECGenParameterSpec") == count
            assert result.stdout.count("| configure |      256 | 💥") == count
