"""
Runs every file under tests/fixtures/<language>/ through the scanner with the
built-in catalogs and checks the findings against annotations in the file.

A line annotated `// expect: <finding>, <finding>` (or with `#` comments)
must produce exactly those findings, each once per listing; every other line
must produce none. A finding is written as its four classification cells,
`<algorithm> | <type> | <operation> | <bits>`, where empty cells, including
unknown values, stay empty (for example `SHA-256 | hash | hash |` and
`AES | block cipher | |`).
"""

import re
from collections import Counter, defaultdict
from pathlib import Path

import pytest

from cryptogrep.classification import Columns
from cryptogrep.languages import available_languages
from cryptogrep.registry import default_registry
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


def parse_columns(item: str) -> Columns:
    algorithm, type, operation, bits = (cell.strip() for cell in item.split("|"))
    return Columns(algorithm, type, operation, bits)


def expected_findings(text: str) -> dict[int, Counter[Columns]]:
    expected: dict[int, Counter[Columns]] = {}
    for number, line in enumerate(text.splitlines(), 1):
        if match := EXPECT.search(line):
            expected[number] = Counter(
                parse_columns(item) for item in match.group(1).split(",")
            )
    return expected


def test_expectations_are_multisets() -> None:
    text = (
        "x\nf()  // expect: AES | AEAD | | 128, AES | AEAD | | 128, "
        "SHA-256 | hash | hash |\n"
    )
    assert expected_findings(text) == {
        2: Counter(
            {
                Columns("AES", "AEAD", "", "128"): 2,
                Columns("SHA-256", "hash", "hash", ""): 1,
            }
        )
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
    actual: defaultdict[int, Counter[Columns]] = defaultdict(Counter)
    for finding in scanner.scan([path]).findings:
        cells = finding.columns
        annotated = Columns(cells.algorithm, cells.type, cells.operation, cells.bits)
        actual[finding.location.start_line][annotated] += 1
        data = finding.to_dict(default_registry()).get("classification", {})
        size = data.get("key_bits")
        assert cells.key_size == (str(size) if isinstance(size, int) else "")
    assert dict(actual) == expected_findings(path.read_text(encoding="utf-8"))
