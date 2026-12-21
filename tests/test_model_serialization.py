import dataclasses
import json
from dataclasses import dataclass
from pathlib import Path

from source_paths import ANCHOR, SRC, SRC_URI

from cryptogrep.classification import Classification, columns
from cryptogrep.model import (
    ArrayValue,
    Evidence,
    Finding,
    Literal,
    LocalOrigin,
    Location,
    ObjectValue,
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
    file = SourceFile(SRC / "main.go", LocalOrigin())
    assert UsageSite.from_dict(site(file).to_dict(), file) == site(file)


def test_object_and_array_values_round_trip() -> None:
    file = SourceFile(SRC / "a.ts", LocalOrigin())
    value = ObjectValue(
        (
            ("name", Literal("RSA-OAEP")),
            ("hash", ObjectValue((("name", Literal("SHA-256")),))),
            ("label", SiteValue(0)),
            ("iv", None),
            ("usages", ArrayValue((Literal("encrypt"), None, ArrayValue(())))),
        )
    )
    with_values = dataclasses.replace(
        site(file), arguments=(value, None, ArrayValue(()))
    )
    data = with_values.to_dict()
    assert data["arguments"][0] == {
        "object": [
            ["name", {"literal": "RSA-OAEP"}],
            ["hash", {"object": [["name", {"literal": "SHA-256"}]]}],
            ["label", {"site": 0}],
            ["iv", None],
            ["usages", {"array": [{"literal": "encrypt"}, None, {"array": []}]}],
        ]
    }
    assert UsageSite.from_dict(json.loads(json.dumps(data)), file) == with_values


def test_serialized_usage_site_does_not_depend_on_the_file() -> None:
    file = SourceFile(SRC / "main.go", LocalOrigin())
    moved = SourceFile(ANCHOR / "elsewhere/main.go", OtherOrigin())
    data = site(file).to_dict()
    assert data == site(moved).to_dict()
    assert UsageSite.from_dict(data, moved) == site(moved)


NEW_GCM = """\
{
    "uri": "{src}/main.go#L15",
    "text": "cipher.NewGCM",
    "library": "crypto",
    "module": "crypto/cipher",
    "symbol": "NewGCM",
    "classification": {
        "asset_type": "algorithm",
        "primitive": "aead",
        "algorithm": "AES",
        "family": "AES",
        "mode": "gcm",
        "key_bits": {
            "unknown": "not-stated"
        },
        "security_bits": {
            "unknown": "not-stated"
        },
        "basis": "symmetric",
        "quantum_safe": true
    },
    "arguments": [
        {
            "position": 1,
            "uri": "{src}/main.go#L14",
            "text": "aes.NewCipher"
        }
    ]
}""".replace("{src}", SRC_URI)


def test_finding_serialization() -> None:
    registry = default_registry()
    classification = Classification.from_data(
        {"primitive": "aead", "mode": "gcm", "algorithm": "AES"}
    )
    file = SourceFile(SRC / "main.go", LocalOrigin())
    finding = Finding(
        location=Location(file, 15, 11, 15, 24),
        root=SRC,
        text="cipher.NewGCM",
        library="crypto",
        module="crypto/cipher",
        symbol="NewGCM",
        classification=classification,
        columns=columns(classification, registry),
        evidence=(Evidence(1, None, Location(file, 14, 13, 14, 26), "aes.NewCipher"),),
    )
    assert json.dumps(finding.to_dict(registry), indent=4) == NEW_GCM


def test_evidence_serialization() -> None:
    registry = default_registry()
    file = SourceFile(SRC / "my dir/é#%.go", LocalOrigin())
    finding = Finding(
        location=Location(file, 3, 1, 3, 16),
        root=SRC,
        text="rsa.GenerateKey",
        library="crypto",
        module="crypto/rsa",
        symbol="GenerateKey",
        classification=None,
        columns=columns(None, registry),
        evidence=(
            Evidence(2, 1024, None, None),
            Evidence(None, None, Location(file, 2, 1, 2, 9), "x.New"),
        ),
    )
    data = finding.to_dict(registry)
    assert data["arguments"] == [{"position": 2, "value": 1024}]
    assert data["uri"] == f"{SRC_URI}/my%20dir/%C3%A9%23%25.go#L3"
    assert data["receiver"] == {
        "uri": f"{SRC_URI}/my%20dir/%C3%A9%23%25.go#L2",
        "text": "x.New",
    }
    plain = dataclasses.replace(finding, evidence=())
    assert "arguments" not in plain.to_dict(registry)
    assert "receiver" not in plain.to_dict(registry)


def test_usage_site_arguments_round_trip() -> None:
    file = SourceFile(SRC / "main.go", LocalOrigin())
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


def test_usage_site_constructions_round_trip() -> None:
    file = SourceFile(SRC / "main.cpp", LocalOrigin())
    construction = dataclasses.replace(site(file), construction=True)
    data = construction.to_dict()
    assert data["construction"] is True
    assert "construction" not in site(file).to_dict()
    assert UsageSite.from_dict(json.loads(json.dumps(data)), file) == construction


def test_integer_and_string_literals_stay_distinct() -> None:
    file = SourceFile(SRC / "main.go", LocalOrigin())
    one = dataclasses.replace(site(file), arguments=(Literal(1),))
    text = dataclasses.replace(site(file), arguments=(Literal("1"),))
    assert UsageSite.from_dict(json.loads(json.dumps(one.to_dict())), file) == one
    assert UsageSite.from_dict(json.loads(json.dumps(text.to_dict())), file) == text
    assert one != text


def test_a_site_without_arguments_has_no_argument_keys() -> None:
    file = SourceFile(SRC / "main.go", LocalOrigin())
    data = site(file).to_dict()
    assert "arguments" not in data
    assert "receiver" not in data


def test_type_arguments_round_trip() -> None:
    file = SourceFile(SRC / "a.swift", LocalOrigin())
    site = UsageSite(
        Symbol("HMAC.authenticationCode", frozenset({"CryptoKit"})),
        "HMAC<SHA256>.authenticationCode",
        Location(file, 1, 1, 1, 30),
        type_arguments=(SiteValue(0), None),
    )
    data = site.to_dict()
    assert data["type_arguments"] == [0, None]
    assert UsageSite.from_dict(data, file) == site
    plain = dataclasses.replace(site, type_arguments=())
    assert "type_arguments" not in plain.to_dict()


def test_site_syntax_round_trip_without_argument_evidence() -> None:
    from cryptogrep.model import Syntax

    file = SourceFile(SRC / "main.go", LocalOrigin())
    for syntax in Syntax:
        use = dataclasses.replace(site(file), syntax=syntax)
        data = json.loads(json.dumps(use.to_dict()))
        assert data["syntax"] == syntax.value
        assert UsageSite.from_dict(data, file).syntax is syntax
