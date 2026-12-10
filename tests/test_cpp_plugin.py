from pathlib import Path

import pytest

from cryptogrep.languages import load_plugin
from cryptogrep.languages.cpp import qualified_name, strip_template_arguments
from cryptogrep.model import LocalOrigin, SourceFile

PROJECT = Path(__file__).parent / "fixtures" / "cpp" / "project"


def local(path: Path) -> SourceFile:
    return SourceFile(path, LocalOrigin())


@pytest.mark.parametrize(
    "text, expected",
    [
        ("a::b", "a::b"),
        ("std::make_unique<Botan::AES_128>", "std::make_unique"),
        ("a::b<c<d>, e>::f", "a::b::f"),
    ],
)
def test_strip_template_arguments(text: str, expected: str) -> None:
    assert strip_template_arguments(text) == expected


@pytest.mark.parametrize(
    "text, name",
    [
        ("Botan::HashFunction::create", "Botan::HashFunction::create"),
        ("::RAND_bytes", "RAND_bytes"),
        ("ns :: make<T>", "ns::make"),
    ],
)
def test_qualified_name(text: str, name: str) -> None:
    assert qualified_name(text) == name


def test_template_arguments_are_not_part_of_the_name(tmp_path: Path) -> None:
    source = tmp_path / "main.cpp"
    source.write_text(
        "#include <lib.h>\n"
        "void f() { derive<Key>(x); lib::derive<Key, 32>(y); lib::Box<int>::make(); }\n"
    )
    sites = load_plugin("cpp").scan_file(local(source)).sites
    assert [site.target.name for site in sites] == [
        "derive",
        "lib::derive",
        "lib::Box::make",
    ]


def test_includes_are_followed_transitively_through_cycles() -> None:
    file = local(PROJECT / "src" / "main.c")
    result = load_plugin("cpp").scan_file(file)
    [site] = [site for site in result.sites if site.target.name == "SHA256"]
    assert site.target.modules == {
        "../include/app/crypto.h",
        "util.h",
        "crypto.h",
        "openssl/sha.h",
    }
    headers = PROJECT / "include" / "app"
    assert result.dependencies == {
        (headers / "crypto.h").resolve(),
        (headers / "util.h").resolve(),
    }
