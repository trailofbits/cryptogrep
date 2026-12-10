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


def write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def write_cycle(directory: Path) -> None:
    """`a.h` and `b.h` include each other; only `c.h` reaches OpenSSL."""
    write(directory / "a.h", '#include "b.h"\n#include "c.h"\n')
    write(directory / "b.h", '#include "a.h"\n')
    write(directory / "c.h", "#include <openssl/sha.h>\n")
    write(
        directory / "file2.c",
        '#include "b.h"\nvoid g(void) { SHA256(d, 1, o); }\n',
    )


def test_include_cycles_give_the_same_result_whatever_was_scanned_before(
    tmp_path: Path,
) -> None:
    write_cycle(tmp_path)
    plugin = load_plugin("cpp")
    plugin.scan_file(local(tmp_path / "a.h"))
    result = plugin.scan_file(local(tmp_path / "file2.c"))
    [site] = result.sites
    assert site.target.modules == {"a.h", "b.h", "c.h", "openssl/sha.h"}
    assert result.dependencies == {
        (tmp_path / name).resolve() for name in ("a.h", "b.h", "c.h")
    }


def test_a_scanned_header_in_a_cycle_is_not_its_own_dependency(
    tmp_path: Path,
) -> None:
    write_cycle(tmp_path)
    result = load_plugin("cpp").scan_file(local(tmp_path / "a.h"))
    assert result.dependencies == {
        (tmp_path / name).resolve() for name in ("b.h", "c.h")
    }


def test_deep_include_chains_are_followed(tmp_path: Path) -> None:
    depth = 2000
    for index in range(depth):
        write(tmp_path / f"h{index}.h", f'#include "h{index + 1}.h"\n')
    write(tmp_path / f"h{depth}.h", "#include <openssl/sha.h>\n")
    write(tmp_path / "main.c", '#include "h0.h"\nvoid g(void) { SHA256(d, 1, o); }\n')
    result = load_plugin("cpp").scan_file(local(tmp_path / "main.c"))
    [site] = result.sites
    assert "openssl/sha.h" in site.target.modules
    assert len(result.dependencies) == depth + 1
