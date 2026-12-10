from pathlib import Path

from cryptogrep.model import Finding, Location, Span


def test_location_uri() -> None:
    location = Location(Path("/src/my code/main.go"), Span(3, 5, 4, 15))
    assert location.uri == "file:///src/my%20code/main.go#L3C5-L4C15"


def test_location_uri_encodes_non_ascii_characters() -> None:
    location = Location(Path("/src/dir é/ü.go"), Span(1, 1, 1, 2))
    assert location.uri == "file:///src/dir%20%C3%A9/%C3%BC.go#L1C1-L1C2"


def test_finding_to_dict() -> None:
    finding = Finding(
        location=Location(Path("/src/pkg/main.go"), Span(3, 5, 3, 15)),
        root=Path("/src"),
        text="sha512.New",
        library="crypto",
        module="crypto/sha512",
        api_type="algorithm/hash/SHA2",
    )
    assert finding.relative_path == Path("pkg/main.go")
    assert finding.to_dict() == {
        "uri": "file:///src/pkg/main.go#L3C5-L3C15",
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
