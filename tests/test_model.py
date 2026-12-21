import os
from pathlib import Path

import pytest
from source_paths import SRC, SRC_URI

from cryptogrep.classification import Classification, columns
from cryptogrep.model import (
    Definition,
    Finding,
    LocalOrigin,
    Location,
    SourceFile,
    TypeRef,
)
from cryptogrep.registry import default_registry
from cryptogrep.treesitter import Grammar


def local(path: str) -> SourceFile:
    return SourceFile(SRC / path, LocalOrigin())


def test_local_uri_names_lines_only() -> None:
    location = Location(local("my code/main.go"), 3, 5, 4, 15)
    assert location.uri == f"{SRC_URI}/my%20code/main.go#L3-L4"


@pytest.mark.parametrize(
    "path, uri",
    [
        ("dir é/ü.go", f"{SRC_URI}/dir%20%C3%A9/%C3%BC.go"),
        ("a#b.go", f"{SRC_URI}/a%23b.go"),
        ("100%.go", f"{SRC_URI}/100%25.go"),
    ],
)
def test_local_uri_encodes_special_characters(path: str, uri: str) -> None:
    location = Location(local(path), 1, 1, 2, 1)
    assert location.uri == f"{uri}#L1-L2"


@pytest.mark.skipif(os.name != "nt", reason="Windows drive and UNC paths")
def test_windows_local_uris() -> None:
    drive = SourceFile(Path(r"C:\src\my dir\é#%.go"), LocalOrigin())
    share = SourceFile(Path(r"\\server\share\a.go"), LocalOrigin())
    assert (
        Location(drive, 3, 1, 4, 5).uri
        == "file:///C:/src/my%20dir/%C3%A9%23%25.go#L3-L4"
    )
    assert Location(share, 3, 1, 3, 5).uri == "file://server/share/a.go#L3"


def test_single_line_uri_names_the_line_once() -> None:
    location = Location(local("main.go"), 7, 2, 7, 9)
    assert location.uri == f"{SRC_URI}/main.go#L7"


def test_fragment_names_lines() -> None:
    assert Location(local("main.go"), 3, 5, 4, 15).fragment == "L3-L4"
    assert Location(local("main.go"), 7, 2, 7, 9).fragment == "L7"


def test_str_is_the_uri() -> None:
    location = Location(local("main.go"), 7, 2, 7, 9)
    assert str(location) == location.uri


def test_location_with_a_local_origin_is_hashable() -> None:
    a = Location(local("main.go"), 3, 5, 4, 15)
    b = Location(local("main.go"), 3, 5, 4, 15)
    assert a == b
    assert hash(a) == hash(b)


def test_source_file_rejects_a_relative_path() -> None:
    with pytest.raises(ValueError, match="absolute"):
        SourceFile(Path("src/main.go"), LocalOrigin())


def test_uri_comes_from_the_origin() -> None:
    class FakeOrigin:
        def uri(self, path: Path, start_line: int, end_line: int) -> str:
            return f"fake:{path.name}:{start_line}:{end_line}"

    location = Location(SourceFile(SRC / "main.go", FakeOrigin()), 3, 1, 4, 2)
    assert str(location) == "fake:main.go:3:4"
    assert location.path == SRC / "main.go"


def finding(classification: Classification | None) -> Finding:
    return Finding(
        location=Location(local("pkg/main.go"), 3, 5, 3, 15),
        root=SRC,
        text="sha512.New",
        library="crypto",
        module="crypto/sha512",
        symbol="New",
        classification=classification,
        columns=columns(classification, default_registry()),
    )


def test_finding_to_dict() -> None:
    sha512 = Classification.from_data({"algorithm": "SHA-512", "operation": "hash"})
    assert finding(sha512).relative_path == Path("pkg/main.go")
    assert finding(sha512).to_dict(default_registry()) == {
        "uri": f"{SRC_URI}/pkg/main.go#L3",
        "text": "sha512.New",
        "library": "crypto",
        "module": "crypto/sha512",
        "symbol": "New",
        "classification": {
            "asset_type": "algorithm",
            "algorithm": "SHA-512",
            "family": "SHA-2",
            "operation": "hash",
            "basis": "symmetric",
            "quantum_safe": True,
        },
    }


def test_unclassified_finding_to_dict_has_no_classification() -> None:
    assert "classification" not in finding(None).to_dict(default_registry())


def test_library_finding_to_dict_has_an_empty_classification() -> None:
    data = finding(Classification.from_data({})).to_dict(default_registry())
    assert data["classification"] == {}


def test_definitions_carry_type_facts() -> None:
    definition = Definition("crypto/aes", "NewCipher")
    assert (definition.is_type, definition.bases, definition.returns) == (False, (), ())
    assert (definition.value_type, definition.is_field) == (None, False)
    typed = Definition(
        "crypto/aes", "NewCipher", returns=(TypeRef("crypto/cipher", "Block"), None)
    )
    assert typed.returns[0] == TypeRef("crypto/cipher", "Block")


def test_location_of_a_node_parsed_from_part_of_the_data() -> None:
    data = "int x;\n/* é */ int y;\n".encode()
    start = data.index(b"int y")
    column = start - data.index(b"/*")
    part = b" " * column + data[start:]
    node = Grammar("c").parse(part).root_node.named_children[0]
    file = local("a.c")
    location = Location.from_node(file, data, node, (start - column, 1))
    assert (location.start_line, location.start_column) == (2, 9)
