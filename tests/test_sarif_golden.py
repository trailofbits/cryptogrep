"""
Checks SARIF logs of the Go policies fixture against the files in
`snapshots/sarif/`: with the three bundled policies, without a policy, and
with the policies as if the fixtures were checked out from GitHub. The
tool version is `VERSION`, the fixtures directory in URIs is
`file:///FIXTURES/` and the working directory `file:///CWD/`.

After a deliberate change to the output, rewrite the files with
`uv run python tests/test_sarif_golden.py` and review the diff.
"""

from __future__ import annotations

import difflib
import json
from pathlib import Path

import pytest
from sarif import validate_sarif

from cryptogrep import sarif
from cryptogrep.policy import Checker, Status, load_policies
from cryptogrep.registry import default_registry
from cryptogrep.remote import GitOrigin, Host
from cryptogrep.scanner import Root, ScanRoot, create_scanner

TESTS = Path(__file__).parent
FIXTURES = TESTS / "fixtures"
FIXTURE = FIXTURES / "go" / "policies.go"
SNAPSHOTS = TESTS / "snapshots" / "sarif"
POLICIES = [
    TESTS.parent / "policies" / f"{name}.json"
    for name in ("legacy", "ecc-128", "quantum-vulnerable")
]
# Not a real commit.
COMMIT = "0123456789abcdef0123456789abcdef01234567"
GITHUB = GitOrigin("https://github.com/o/r", COMMIT, FIXTURES, Host.GITHUB)
# The snapshot of each case: whether it checks the policies, and the root.
CASES: dict[str, tuple[bool, Root]] = {
    "go-policies.sarif": (True, FIXTURE),
    "go-policies-inventory.sarif": (False, FIXTURE),
    "go-policies-remote.sarif": (True, ScanRoot(FIXTURE, GITHUB)),
}


def render(policies: bool, root: Root) -> str:
    """The log as `scan --format sarif` prints it, made stable."""
    registry = default_registry()
    findings = create_scanner().scan([root]).findings
    checker = Checker(load_policies(POLICIES, registry), registry) if policies else None
    log = sarif.document(
        findings,
        checker,
        frozenset(Status) - {Status.OK},
        tool_version="VERSION",
        working_directory=TESTS,
    )
    validate_sarif(log)
    text = json.dumps(log, indent=4) + "\n"
    text = text.replace(f"{FIXTURES.as_uri()}/", "file:///FIXTURES/")
    return text.replace(f"{TESTS.as_uri()}/", "file:///CWD/")


@pytest.mark.parametrize(("snapshot", "case"), CASES.items())
def test_sarif_snapshot(snapshot: str, case: tuple[bool, Root]) -> None:
    expected = (SNAPSHOTS / snapshot).read_text()
    actual = render(*case)
    diff = "".join(
        difflib.unified_diff(
            expected.splitlines(keepends=True),
            actual.splitlines(keepends=True),
            f"snapshots/sarif/{snapshot}",
            snapshot,
        )
    )
    assert actual == expected, diff


def write() -> None:
    SNAPSHOTS.mkdir(exist_ok=True)
    for snapshot, case in CASES.items():
        (SNAPSHOTS / snapshot).write_text(render(*case))


if __name__ == "__main__":
    write()
