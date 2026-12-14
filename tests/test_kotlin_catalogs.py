"""The Kotlin fixtures restate Java fixtures; their findings must agree."""

from collections import Counter
from pathlib import Path

import pytest
from test_fixtures import FIXTURES, expected_findings

from cryptogrep.classification import Columns

PAIRS = ["Jdk", "Android", "AndroidTls", "AndroidX", "SpongyCastle"]


def cells(path: Path) -> Counter[Columns]:
    """Every finding a fixture expects, wherever it is."""
    found: Counter[Columns] = Counter()
    for line in expected_findings(path.read_text()).values():
        found.update(line)
    return found


@pytest.mark.parametrize("name", PAIRS)
def test_kotlin_and_java_fixtures_agree(name: str) -> None:
    kotlin = cells(FIXTURES / "kotlin" / f"{name}.kt")
    assert kotlin
    assert kotlin == cells(FIXTURES / "java" / f"{name}.java")
