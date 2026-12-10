import json
from pathlib import Path

from click.testing import CliRunner

from cryptogrep.cli import main

FIXTURE = Path(__file__).parent / "fixtures" / "go" / "stdlib.go"


def test_scan_prints_json_findings():
    result = CliRunner().invoke(main, ["scan", "-l", "go", "-p", str(FIXTURE)])
    assert result.exit_code == 0, result.output
    findings = json.loads(result.output)
    assert ("sha.New", "algorithm/hash/SHA2") in {
        (finding["text"], finding["api_type"]) for finding in findings
    }


def test_scan_ignore_api_types():
    result = CliRunner().invoke(
        main, ["scan", "-p", str(FIXTURE), "--ignore-api-types", "library|generic"]
    )
    assert result.exit_code == 0, result.output
    api_types = {finding["api_type"] for finding in json.loads(result.output)}
    assert api_types and not any(
        t.startswith(("library", "generic")) for t in api_types
    )


def test_scan_extra_catalog_dir(tmp_path):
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
        main, ["scan", "-p", str(source), "--catalog", str(tmp_path / "catalogs")]
    )
    assert result.exit_code == 0, result.output
    assert [f["library"] for f in json.loads(result.output)] == ["kms"]
