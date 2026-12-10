import json
import os
import sqlite3
import tomllib
from collections.abc import Iterator
from pathlib import Path

import pytest
from click.testing import CliRunner

from cryptogrep import cache as cache_module
from cryptogrep.cli import main

FIXTURES = Path(__file__).parent / "fixtures"
FIXTURE = FIXTURES / "go" / "stdlib.go"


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
        ["report", "hotspots"],
        ["report", "api-type"],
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
    assert ("sha.New", "algorithm/hash/SHA2") in {
        (finding["text"], finding["api_type"]) for finding in findings
    }


def test_scan_json_has_only_uri_locations() -> None:
    result = CliRunner().invoke(main, ["scan", "-l", "go", str(FIXTURE)])
    assert result.exit_code == 0, result.output
    findings = json.loads(result.stdout)
    assert findings
    for finding in findings:
        assert set(finding) == {"uri", "text", "library", "module", "api_type"}
    assert any(
        f["text"] == "aes.NewCipher" and f["uri"] == f"{FIXTURE.as_uri()}#L14-L14"
        for f in findings
    )


def test_scan_ignore_api_types() -> None:
    result = CliRunner().invoke(
        main, ["scan", str(FIXTURE), "--ignore-api-types", "library|generic"]
    )
    assert result.exit_code == 0, result.output
    api_types = {finding["api_type"] for finding in json.loads(result.stdout)}
    assert api_types and not any(
        t.startswith(("library", "generic")) for t in api_types
    )


def test_scan_extra_catalog_dir(tmp_path: Path) -> None:
    source = tmp_path / "main.go"
    source.write_text(
        'package main\nimport "example.com/kms"\nfunc main() { kms.Wrap() }\n'
    )
    catalogs = tmp_path / "catalogs" / "go"
    catalogs.mkdir(parents=True)
    (catalogs / "kms.toml").write_text(
        'library = "kms"\nversion = 2\n'
        '[modules."example.com/kms".symbols]\nWrap = ["library/kms"]\n'
    )
    result = CliRunner().invoke(
        main, ["scan", str(source), "--catalog", str(tmp_path / "catalogs")]
    )
    assert result.exit_code == 0, result.output
    assert [f["library"] for f in json.loads(result.stdout)] == ["kms"]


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
        ["report", "hotspots"],
        ["report", "api-type"],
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
    (catalogs / "bad.toml").write_text('library = "bad"\nversion = 2\n')
    catalog = ["--catalog", str(tmp_path / "catalogs")]
    result = CliRunner().invoke(main, [*command, *catalog, str(FIXTURE)])
    assert result.exit_code == 1
    assert list(isolated.iterdir()) == []


@pytest.mark.parametrize(
    "command",
    [
        ["scan"],
        ["report", "libraries"],
        ["report", "hotspots"],
        ["report", "api-type"],
        ["build", "-l", "go", "-n", "example"],
    ],
)
@pytest.mark.parametrize("kind", ["device", "fifo"])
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
    assert f"Error: '{path}' is not a file or directory\n" in result.output
    assert list(isolated.iterdir()) == []


@pytest.mark.parametrize(
    "command",
    [
        ["scan", str(FIXTURE)],
        ["report", "libraries", str(FIXTURE)],
        ["report", "hotspots", str(FIXTURE)],
        ["report", "api-type", str(FIXTURE)],
        ["build", "-l", "go", "-n", "Lib", str(FIXTURE)],
    ],
)
def test_an_invalid_ignore_api_types_pattern_is_a_usage_error(
    command: list[str],
) -> None:
    result = CliRunner().invoke(main, [*command, "--ignore-api-types", "("])
    assert result.exit_code == 2
    assert result.exception is None or isinstance(result.exception, SystemExit)
    assert (
        "Invalid value for '--ignore-api-types': '(' is not a valid regular "
        "expression: missing ), unterminated subpattern at position 0"
    ) in result.output


def test_scan_reports_catalog_errors_without_traceback(tmp_path: Path) -> None:
    catalogs = tmp_path / "catalogs" / "go"
    catalogs.mkdir(parents=True)
    (catalogs / "bad.toml").write_text('library = "bad"\nversion = 2\n')
    result = CliRunner().invoke(
        main, ["scan", str(FIXTURE), "--catalog", str(tmp_path / "catalogs")]
    )
    assert result.exit_code == 1
    assert result.exception is None or isinstance(result.exception, SystemExit)
    assert f"Error: '{catalogs / 'bad.toml'}': missing 'modules'" in result.output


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


def test_scan_help_mentions_symlinked_directories_are_not_followed() -> None:
    result = CliRunner().invoke(main, ["scan", "--help"])
    assert result.exit_code == 0, result.output
    assert "symlinked directories" in result.output.lower()


def test_scan_reports_unreadable_paths_and_fails(tmp_path: Path) -> None:
    source = 'package main\nimport "crypto/md5"\nfunc main() { md5.Sum(nil) }\n'
    (tmp_path / "a.go").write_text(source)
    locked = tmp_path / "locked"
    locked.mkdir()
    locked.chmod(0)
    try:
        if os.access(locked, os.R_OK):
            pytest.skip("permissions are not enforced (running as root?)")
        result = CliRunner().invoke(main, ["scan", str(tmp_path)])
    finally:
        locked.chmod(0o755)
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
    cache = tmp_path / "elsewhere.db"
    result = CliRunner().invoke(main, ["scan", str(FIXTURE), "-c", str(cache)])
    assert result.exit_code == 0, result.output
    assert cache.exists()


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
        (["hotspots"], "algorithm/hash/MD5 (Hotspots by API type) 💥"),
        (["api-type", "-t", "hash/SHA2"], "cpp/project/src/main.c#L5-L5"),
    ],
)
def test_reports(command: list[str], expected: str) -> None:
    result = CliRunner().invoke(main, ["report", *command, str(FIXTURES)])
    assert result.exit_code == 0, result.output
    assert expected in result.stdout
    assert "\x1b[" not in result.stdout


def test_reports_are_colored_on_a_terminal() -> None:
    result = CliRunner().invoke(
        main, ["report", "libraries", str(FIXTURES)], color=True
    )
    assert result.exit_code == 0, result.output
    assert "\x1b[34m\n  OpenSSL\x1b[0m (API use by library)" in result.stdout


def test_api_type_report_filters_api_types() -> None:
    result = CliRunner().invoke(
        main, ["report", "api-type", "--api-type", "hash/MD5", str(FIXTURES)]
    )
    assert result.exit_code == 0, result.output
    assert "algorithm/hash/MD5 (Matches by location)" in result.stdout
    assert "SHA2" not in result.stdout


def test_report_reports_unreadable_paths_and_fails(tmp_path: Path) -> None:
    source = 'package main\nimport "crypto/md5"\nfunc main() { md5.Sum(nil) }\n'
    (tmp_path / "a.go").write_text(source)
    locked = tmp_path / "locked"
    locked.mkdir()
    locked.chmod(0)
    try:
        if os.access(locked, os.R_OK):
            pytest.skip("permissions are not enforced (running as root?)")
        result = CliRunner().invoke(main, ["report", "libraries", str(tmp_path)])
    finally:
        locked.chmod(0o755)
    assert result.exit_code == 1
    assert "crypto (API use by library)" in result.stdout
    assert "could not read 1 path" in result.stderr


def test_build(tmp_path: Path) -> None:
    header = tmp_path / "lib" / "include" / "lib" / "hash.h"
    header.parent.mkdir(parents=True)
    header.write_text("int lib_sha256(const char *in);\n")
    (tmp_path / "lib" / "test").mkdir()
    (tmp_path / "lib" / "test" / "t.h").write_text("int t_md5(void);\n")
    result = CliRunner().invoke(
        main,
        ["build", "-l", "cpp", "-n", "lib", str(tmp_path / "lib"), "--exclude", "test"],
    )
    assert result.exit_code == 0, result.output
    catalog = tomllib.loads(result.stdout)
    assert catalog["library"] == "lib"
    assert catalog["modules"] == {
        "lib/hash.h": {"symbols": {"lib_sha256": ["algorithm/hash/SHA2"]}}
    }


def test_build_defaults_to_the_current_directory(isolated: Path) -> None:
    (isolated / "aead.go").write_text("package aead\nfunc Seal() {}\n")
    result = CliRunner().invoke(
        main,
        ["build", "-l", "go", "-n", "x", "--library-prefix", "example.com/x/"],
    )
    assert result.exit_code == 0, result.output
    assert tomllib.loads(result.stdout)["modules"] == {
        "example.com/x": {"symbols": {"Seal": ["library/x"]}}
    }


def test_build_reports_unreadable_paths_and_fails(tmp_path: Path) -> None:
    (tmp_path / "a.h").write_text("int a_sha256(void);\n")
    locked = tmp_path / "locked"
    locked.mkdir()
    locked.chmod(0)
    try:
        if os.access(locked, os.R_OK):
            pytest.skip("permissions are not enforced (running as root?)")
        result = CliRunner().invoke(
            main, ["build", "-l", "cpp", "-n", "a", str(tmp_path)]
        )
    finally:
        locked.chmod(0o755)
    assert result.exit_code == 1
    assert "a.h" in tomllib.loads(result.stdout)["modules"]
    assert "could not read 1 path" in result.stderr


def test_exclude_help() -> None:
    result = CliRunner().invoke(main, ["scan", "--help"], terminal_width=200)
    assert (
        "Skip files and directories matching this gitignore-like pattern.\n"
    ) in result.output


def test_the_summary_counts_unreadable_paths(tmp_path: Path) -> None:
    for name in ("a", "b"):
        locked = tmp_path / name
        locked.mkdir()
        locked.chmod(0)
    try:
        if os.access(tmp_path / "a", os.R_OK):
            pytest.skip("permissions are not enforced (running as root?)")
        result = CliRunner().invoke(main, ["scan", str(tmp_path)])
    finally:
        for name in ("a", "b"):
            (tmp_path / name).chmod(0o755)
    assert result.exit_code == 1
    assert result.stderr.endswith("could not read 2 paths (see warnings above)\n")
