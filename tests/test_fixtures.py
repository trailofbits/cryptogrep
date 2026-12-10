"""
Runs every file under tests/fixtures/<language>/ through the scanner with the
built-in catalogs and checks the findings against annotations in the file.

A line annotated `// expect: <api type>, <api type>` (or with `#` comments)
must produce exactly those API types; every other line must produce none.
"""

import re
from collections import defaultdict
from pathlib import Path

import pytest

from cryptogrep.languages import available_languages
from cryptogrep.scanner import create_scanner

FIXTURES = Path(__file__).parent / "fixtures"
EXPECT = re.compile(r"(?://|#)\s*expect:\s*(.+?)\s*$", re.MULTILINE)


def fixture_files() -> list[tuple[str, Path]]:
    return [
        (language, path)
        for language in available_languages()
        for path in sorted((FIXTURES / language).glob("**/*"))
        if path.is_file()
    ]


def expected_findings(path: Path) -> dict[int, set[str]]:
    expected: dict[int, set[str]] = {}
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if match := EXPECT.search(line):
            expected[number] = {item.strip() for item in match.group(1).split(",")}
    return expected


@pytest.mark.parametrize(
    "language, path",
    fixture_files(),
    ids=[f"{language}/{path.name}" for language, path in fixture_files()],
)
def test_fixture(language: str, path: Path) -> None:
    scanner = create_scanner([language])
    actual: defaultdict[int, set[str]] = defaultdict(set)
    for finding in scanner.scan([path]).findings:
        actual[finding.location.span.start_line].add(finding.api_type)
    assert dict(actual) == expected_findings(path)
