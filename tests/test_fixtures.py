"""
Runs every file under tests/fixtures/<language>/ through the scanner with the
built-in catalogs and checks the findings against annotations in the file.

A line annotated `// expect: <api type>, <api type>` (or with `#` comments)
must produce exactly those API types, each once per listing; every other
line must produce none.
"""

import re
from collections import Counter, defaultdict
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


def expected_findings(text: str) -> dict[int, Counter[str]]:
    expected: dict[int, Counter[str]] = {}
    for number, line in enumerate(text.splitlines(), 1):
        if match := EXPECT.search(line):
            expected[number] = Counter(
                item.strip() for item in match.group(1).split(",")
            )
    return expected


def test_expectations_are_multisets() -> None:
    assert expected_findings("x\nf()  // expect: a/b, a/b, c\n") == {
        2: Counter({"a/b": 2, "c": 1})
    }


@pytest.mark.parametrize("language", available_languages())
def test_every_language_has_fixtures(language: str) -> None:
    assert any(lang == language for lang, _ in fixture_files())


@pytest.mark.parametrize(
    "language, path",
    fixture_files(),
    ids=[f"{language}/{path.name}" for language, path in fixture_files()],
)
def test_fixture(language: str, path: Path) -> None:
    scanner = create_scanner([language])
    actual: defaultdict[int, Counter[str]] = defaultdict(Counter)
    for finding in scanner.scan([path]).findings:
        actual[finding.location.span.start_line][finding.api_type] += 1
    assert dict(actual) == expected_findings(path.read_text(encoding="utf-8"))
