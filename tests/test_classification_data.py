"""Checks the shipped classification files."""

import json
import time
from pathlib import Path

import pytest

from cryptogrep.catalog import Catalog
from cryptogrep.classification import Rules, ValueTable
from cryptogrep.languages import available_languages
from cryptogrep.scanner import BUILTIN_CATALOGS
from cryptogrep.validate import validate

# The libraries whose classification covers every symbol of their catalog.
COMPLETE = {
    ("cpp", "openssl"),
    ("go", "crypto"),
    ("go", "tink"),
    ("go", "x-crypto"),
    ("java", "bouncycastle"),
    ("java", "jdk"),
    ("python", "bcrypt"),
    ("python", "cryptography"),
    ("python", "hashlib"),
    ("python", "hmac"),
    ("python", "secrets"),
    ("python", "ssl"),
}


def catalog_files() -> list[tuple[str, Path]]:
    return [
        (language, path)
        for language in available_languages()
        for path in sorted((BUILTIN_CATALOGS / language).glob("*.json"))
    ]


@pytest.mark.parametrize(
    ("language", "path"), catalog_files(), ids=lambda p: getattr(p, "name", p)
)
def test_shipped_files_match_their_schemas(language: str, path: Path) -> None:
    # The scanner skips the schema check for the built-in catalogs, so this
    # test is what guarantees it.
    schema = (
        "classification" if path.name.endswith(".classification.json") else "catalog"
    )
    validate(schema, json.loads(path.read_bytes()), f"'{path}'")


def test_every_classification_file_loads() -> None:
    for language in available_languages():
        directory = BUILTIN_CATALOGS / language
        Catalog().add_dirs([directory], prevalidated=[directory])


def test_every_classification_file_passes_the_full_checks() -> None:
    # The scanner skips the schema, the registry checks of facts and the
    # checks of argument values merged with their classifications for the
    # built-in catalogs; this runs them all.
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
        tables = {
            name: ValueTable.from_data(table)
            for name, table in classification.get("tables", {}).items()
        }
        rules = Rules.from_data(classification["modules"].get(module, {}), tables)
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
        directory = BUILTIN_CATALOGS / language
        Catalog().add_dirs([directory], prevalidated=[directory])
    # About 0.1 s for all four languages, 0.045 s of it for the Java
    # catalogs and their classifications; the budget is 0.15 s.
    assert time.perf_counter() - start < 0.15
