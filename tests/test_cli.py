import json
import os
from pathlib import Path

import pytest
from click.testing import CliRunner

from cryptogrep.cli import main

FIXTURE = Path(__file__).parent / "fixtures" / "go" / "stdlib.go"


def uri_path(uri: str) -> str:
    return uri.split("#", 1)[0]


@pytest.mark.parametrize("command", [[], ["scan"]])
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
    assert f"🚀 - parsing {FIXTURE}" in result.stderr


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


def test_scan_reports_catalog_errors_without_traceback(tmp_path: Path) -> None:
    catalogs = tmp_path / "catalogs" / "go"
    catalogs.mkdir(parents=True)
    (catalogs / "bad.toml").write_text('library = "bad"\nversion = 2\n')
    result = CliRunner().invoke(
        main, ["scan", str(FIXTURE), "--catalog", str(tmp_path / "catalogs")]
    )
    assert result.exit_code == 1
    assert result.exception is None or isinstance(result.exception, SystemExit)
    assert f"Error: {catalogs / 'bad.toml'}: missing 'modules'" in result.output


def test_scan_requires_a_language_for_files_of_unknown_type(tmp_path: Path) -> None:
    notes = tmp_path / "notes.txt"
    notes.write_text(
        'package main\nimport "crypto/md5"\nfunc main() { md5.Sum(nil) }\n'
    )
    result = CliRunner().invoke(main, ["scan", str(notes)])
    assert result.exit_code == 2
    assert str(notes) in result.output
    assert "-l/--language" in result.output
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
    assert "could not read 1 path" in result.stderr
