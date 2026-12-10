from pathlib import Path

from cryptogrep.model import Finding, LocalOrigin, Location, SourceFile


def local(path: str) -> SourceFile:
    return SourceFile(Path(path), LocalOrigin())


def test_local_uri_names_lines_only() -> None:
    location = Location(local("/src/my code/main.go"), 3, 5, 4, 15)
    assert location.uri == "file:///src/my%20code/main.go#L3-L4"


def test_single_line_uri_repeats_the_line() -> None:
    location = Location(local("/src/main.go"), 7, 2, 7, 9)
    assert location.uri == "file:///src/main.go#L7-L7"


def test_fragment_names_lines() -> None:
    assert Location(local("/src/main.go"), 3, 5, 4, 15).fragment == "L3-L4"


def test_str_is_the_uri() -> None:
    location = Location(local("/src/main.go"), 7, 2, 7, 9)
    assert str(location) == location.uri


def test_uri_comes_from_the_origin() -> None:
    class FakeOrigin:
        def uri(self, path: Path, start_line: int, end_line: int) -> str:
            return f"fake:{path.name}:{start_line}:{end_line}"

    location = Location(SourceFile(Path("/src/main.go"), FakeOrigin()), 3, 1, 4, 2)
    assert str(location) == "fake:main.go:3:4"
    assert location.path == Path("/src/main.go")


def test_finding_to_dict() -> None:
    finding = Finding(
        location=Location(local("/src/pkg/main.go"), 3, 5, 3, 15),
        root=Path("/src"),
        text="sha512.New",
        library="crypto",
        module="crypto/sha512",
        api_type="algorithm/hash/SHA2",
    )
    assert finding.relative_path == Path("pkg/main.go")
    assert finding.to_dict() == {
        "uri": "file:///src/pkg/main.go#L3-L3",
        "path": "/src/pkg/main.go",
        "relative_path": "pkg/main.go",
        "start_line": 3,
        "start_column": 5,
        "end_line": 3,
        "end_column": 15,
        "text": "sha512.New",
        "library": "crypto",
        "module": "crypto/sha512",
        "api_type": "algorithm/hash/SHA2",
    }
