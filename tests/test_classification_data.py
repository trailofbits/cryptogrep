"""Checks the shipped classification files."""

import json
import time
from pathlib import Path

import pytest

from cryptogrep.catalog import Catalog
from cryptogrep.classification import Rules
from cryptogrep.languages import available_languages
from cryptogrep.scanner import BUILTIN_CATALOGS

# The libraries whose classification covers every symbol of their catalog.
COMPLETE = {("go", "crypto"), ("go", "tink")}


def catalog_files() -> list[tuple[str, Path]]:
    return [
        (language, path)
        for language in available_languages()
        for path in sorted((BUILTIN_CATALOGS / language).glob("*.json"))
    ]


def test_every_classification_file_loads() -> None:
    for language in available_languages():
        Catalog().add_dirs([BUILTIN_CATALOGS / language])


@pytest.mark.parametrize(("language", "library"), sorted(COMPLETE))
def test_completeness(language: str, library: str) -> None:
    symbols = json.loads((BUILTIN_CATALOGS / language / f"{library}.json").read_text())
    classification = json.loads(
        (BUILTIN_CATALOGS / language / f"{library}.classification.json").read_text()
    )
    unclassified = []
    for module, entry in symbols["modules"].items():
        rules = Rules.from_data(classification["modules"].get(module, {}))
        unclassified += [
            f"{module}.{name}" for name in entry["symbols"] if not rules.resolve(name)
        ]
    assert unclassified == []


def test_shipped_files_end_with_a_newline_and_indent_with_four_spaces() -> None:
    for _, path in catalog_files():
        text = path.read_text()
        assert text == json.dumps(json.loads(text), indent=4, ensure_ascii=False) + "\n"


@pytest.mark.slow
def test_catalogs_load_quickly() -> None:
    start = time.perf_counter()
    for language in available_languages():
        Catalog().add_dirs([BUILTIN_CATALOGS / language])
    # The typed Go catalogs and their classifications (about 2,300 symbols)
    # take about 0.22 s, mostly JSON Schema validation.
    assert time.perf_counter() - start < 0.3
