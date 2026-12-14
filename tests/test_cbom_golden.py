"""
Checks the CBOM of one fixture per language against the files in
`snapshots/cbom/`, with a fixed serial number, time and tool version, and
the fixtures directory in locations replaced by `file:///FIXTURES/`.

After a deliberate change to the output, rewrite the files with
`uv run python tests/test_cbom_golden.py` and review the diff.
"""

from __future__ import annotations

import difflib
import json
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

import pytest
from cyclonedx import validate_cbom

from cryptogrep import cbom
from cryptogrep.registry import default_registry
from cryptogrep.scanner import create_scanner

FIXTURES = Path(__file__).parent / "fixtures"
SNAPSHOTS = Path(__file__).parent / "snapshots" / "cbom"
# The snapshot of each fixture.
CASES = {
    "go/policies.go": "go-policies.cbom.json",
    "cpp/openssl.c": "c-openssl.cbom.json",
    "python/cryptography.py": "python-cryptography.cbom.json",
    "java/Jdk.java": "java-jdk.cbom.json",
    "javascript/node.js": "javascript-node.cbom.json",
    "swift/cryptokit.swift": "swift-cryptokit.cbom.json",
    "kotlin/Jdk.kt": "kotlin-jdk.cbom.json",
}
SERIAL = UUID("00000000-0000-4000-8000-000000000000")
TIMESTAMP = datetime(2026, 1, 1, tzinfo=UTC)


def render(fixture: str) -> str:
    """The CBOM of a fixture as `scan --format cbom` prints it, made stable."""
    findings = create_scanner().scan([FIXTURES / fixture]).findings
    document = cbom.document(
        findings,
        default_registry(),
        tool_version="VERSION",
        serial=SERIAL,
        timestamp=TIMESTAMP,
    )
    validate_cbom(document)
    text = json.dumps(document, indent=4) + "\n"
    return text.replace(f"{FIXTURES.as_uri()}/", "file:///FIXTURES/")


@pytest.mark.parametrize(("fixture", "snapshot"), CASES.items())
def test_cbom_snapshot(fixture: str, snapshot: str) -> None:
    expected = (SNAPSHOTS / snapshot).read_text()
    actual = render(fixture)
    diff = "".join(
        difflib.unified_diff(
            expected.splitlines(keepends=True),
            actual.splitlines(keepends=True),
            f"snapshots/cbom/{snapshot}",
            fixture,
        )
    )
    assert actual == expected, diff


def write() -> None:
    SNAPSHOTS.mkdir(exist_ok=True)
    for fixture, snapshot in CASES.items():
        (SNAPSHOTS / snapshot).write_text(render(fixture))


if __name__ == "__main__":
    write()
