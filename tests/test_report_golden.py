"""Exact redirected CLI output for the four reports."""

from pathlib import Path

import pytest
from click.testing import CliRunner

from cryptogrep.cli import main

TESTS = Path(__file__).parent
FIXTURES = TESTS / "fixtures"
POLICY = TESTS.parent / "policies/quantum-vulnerable.json"


@pytest.mark.parametrize("command", ["algorithms", "operations", "libraries", "policy"])
def test_redirected_report(command: str) -> None:
    paths = [FIXTURES / "go/report_signer.go"]
    if command == "policy":
        paths.append(FIXTURES / "python/report_certificates.py")
    else:
        paths.append(FIXTURES / "go/report_sites.go")
    args = ["report", command, "--no-cache", "--policy", str(POLICY)]
    result = CliRunner().invoke(
        main, [*args, *map(str, paths)], env={"COLUMNS": "80"}, terminal_width=80
    )
    assert result.exit_code == 0, result.output
    expected = TESTS / "snapshots/reports" / f"{command}.txt"
    assert result.stdout == expected.read_text(encoding="utf-8")


def test_documented_curve_example(tmp_path: Path) -> None:
    """Check the report shown for the two matches in the filtering example."""
    doc = (TESTS.parent / "doc/output.md").read_text(encoding="utf-8")
    source = tmp_path / "key.py"
    source.write_text(
        "from cryptography.hazmat.primitives.asymmetric import ec\n"
        "key = ec.generate_private_key(ec.SECP256R1())\n"
    )
    result = CliRunner().invoke(
        main, ["report", "algorithms", "--no-cache", str(source)]
    )
    assert result.exit_code == 0, result.output
    assert source.read_text().strip() in doc
    assert result.stdout.strip() in doc
