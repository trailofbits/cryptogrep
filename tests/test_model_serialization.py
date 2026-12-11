import dataclasses
import json
from dataclasses import dataclass
from pathlib import Path

from cryptogrep.classification import Classification, columns
from cryptogrep.model import (
    Finding,
    Literal,
    LocalOrigin,
    Location,
    SiteValue,
    SourceFile,
    Symbol,
    UsageSite,
)
from cryptogrep.registry import default_registry


@dataclass(frozen=True)
class OtherOrigin:
    def uri(self, path: Path, start_line: int, end_line: int) -> str:
        return f"other:{path}#{start_line}"


def site(file: SourceFile) -> UsageSite:
    return UsageSite(
        target=Symbol("New", frozenset({"crypto/sha512", "crypto/sha256"})),
        text="sha512.New",
        location=Location(file, 1, 2, 3, 4),
    )


def test_usage_site_round_trips() -> None:
    file = SourceFile(Path("/src/main.go"), LocalOrigin())
    assert UsageSite.from_dict(site(file).to_dict(), file) == site(file)


def test_serialized_usage_site_does_not_depend_on_the_file() -> None:
    file = SourceFile(Path("/src/main.go"), LocalOrigin())
    moved = SourceFile(Path("/elsewhere/main.go"), OtherOrigin())
    data = site(file).to_dict()
    assert data == site(moved).to_dict()
    assert UsageSite.from_dict(data, moved) == site(moved)


NEW_GCM = """\
{
    "uri": "file:///src/main.go#L15-L15",
    "text": "cipher.NewGCM(block)",
    "library": "crypto",
    "module": "crypto/cipher",
    "symbol": "NewGCM",
    "classification": {
        "asset_type": "algorithm",
        "primitive": "aead",
        "algorithm": {
            "unknown": "not-captured-yet",
            "argument": 1
        },
        "family": {
            "unknown": "not-captured-yet",
            "argument": 1
        },
        "mode": "gcm",
        "security_bits": {
            "unknown": "not-captured-yet",
            "argument": 1
        },
        "basis": {
            "unknown": "not-captured-yet",
            "argument": 1
        },
        "quantum_safe": {
            "unknown": "not-captured-yet",
            "argument": 1
        }
    }
}"""


def test_finding_serialization() -> None:
    registry = default_registry()
    classification = Classification.from_data(
        {
            "primitive": "aead",
            "mode": "gcm",
            "algorithm": {"unknown": "selected-by-argument", "argument": 1},
        }
    ).as_found()
    finding = Finding(
        location=Location(
            SourceFile(Path("/src/main.go"), LocalOrigin()), 15, 11, 15, 31
        ),
        root=Path("/src"),
        text="cipher.NewGCM(block)",
        library="crypto",
        module="crypto/cipher",
        symbol="NewGCM",
        classification=classification,
        columns=columns(classification, registry),
    )
    assert json.dumps(finding.to_dict(registry), indent=4) == NEW_GCM


def test_usage_site_arguments_round_trip() -> None:
    file = SourceFile(Path("/src/main.go"), LocalOrigin())
    with_arguments = dataclasses.replace(
        site(file),
        arguments=(Literal("aes-128-gcm"), None, Literal(1024), SiteValue(0)),
        receiver=SiteValue(2),
    )
    data = with_arguments.to_dict()
    assert data["arguments"] == [
        {"literal": "aes-128-gcm"},
        None,
        {"literal": 1024},
        {"site": 0},
    ]
    assert data["receiver"] == 2
    assert UsageSite.from_dict(json.loads(json.dumps(data)), file) == with_arguments


def test_integer_and_string_literals_stay_distinct() -> None:
    file = SourceFile(Path("/src/main.go"), LocalOrigin())
    one = dataclasses.replace(site(file), arguments=(Literal(1),))
    text = dataclasses.replace(site(file), arguments=(Literal("1"),))
    assert UsageSite.from_dict(json.loads(json.dumps(one.to_dict())), file) == one
    assert UsageSite.from_dict(json.loads(json.dumps(text.to_dict())), file) == text
    assert one != text


def test_a_site_without_arguments_has_no_argument_keys() -> None:
    file = SourceFile(Path("/src/main.go"), LocalOrigin())
    data = site(file).to_dict()
    assert "arguments" not in data
    assert "receiver" not in data
