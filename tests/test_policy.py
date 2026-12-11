import json
from pathlib import Path
from typing import Any

import pytest

from cryptogrep import vocabulary
from cryptogrep.policy import (
    AnyOf,
    Conditions,
    Flag,
    Number,
    PolicyError,
    Text,
    load_policies,
    load_policy,
)
from cryptogrep.registry import default_registry

POLICIES = Path(__file__).parents[1] / "policies"
REGISTRY = default_registry()


def write(path: Path, data: object) -> Path:
    path.write_text(json.dumps(data))
    return path


def policy_data(*whens: dict[str, Any], **changes: object) -> dict[str, Any]:
    rules = [
        {"id": f"R{i}", "message": "M.", "when": when} for i, when in enumerate(whens)
    ]
    return {"name": "p", "description": "D", "rules": rules} | changes


def test_shipped_policies_load() -> None:
    names = {
        "legacy.json": (
            "legacy",
            [
                "LOW-STRENGTH",
                "TDEA",
                "SKIPJACK",
                "DSA",
                "SHA1-SIGNATURE",
                "RSA-PKCS1V15-ENCRYPTION",
                "BROKEN-HASH",
                "BROKEN-CIPHER",
                "SMALL-BLOCK",
                "OLD-TLS",
            ],
        ),
        "ecc-128.json": ("ecc-128", ["ECC-128"]),
        "quantum-vulnerable.json": ("quantum-vulnerable", ["QUANTUM-VULNERABLE"]),
    }
    for file, (name, ids) in names.items():
        policy = load_policy(POLICIES / file, REGISTRY)
        assert policy.name == name
        assert [rule.id for rule in policy.rules] == ids
        assert not any(rule.flag_unknown for rule in policy.rules)


def test_custom_policy_loads(tmp_path: Path) -> None:
    data = policy_data(
        {
            "family": "DES",
            "operation": ["sign", "verify"],
            "curve": {"not": "P-256"},
            "group": {"not": ["ffdhe2048", "ffdhe3072"]},
            "key_bits": 1024,
            "security_bits": {"lt": 112, "not": [80]},
            "quantum_safe": False,
            "any": [{"symbol": "New"}, {"key_bits": [1, 2]}],
        },
        {"library": "x"},
        flag_unknown=True,
    )
    data["rules"][1]["flag_unknown"] = False
    policy = load_policy(write(tmp_path / "p.json", data), REGISTRY)
    first, second = policy.rules
    assert first.id == "R0"
    assert first.message == "M."
    assert first.flag_unknown is True
    assert second.flag_unknown is False
    assert first.when == Conditions(
        (
            ("family", Text(frozenset({"DES"}))),
            ("operation", Text(frozenset({"sign", "verify"}))),
            ("curve", Text(frozenset({"P-256"}), negated=True)),
            ("group", Text(frozenset({"ffdhe2048", "ffdhe3072"}), negated=True)),
            ("key_bits", Number(values=frozenset({1024}))),
            ("security_bits", Number(lt=112, excluded=frozenset({80}))),
            ("quantum_safe", Flag(False)),
            (
                "any",
                AnyOf(
                    (
                        Conditions((("symbol", Text(frozenset({"New"}))),)),
                        Conditions((("key_bits", Number(values=frozenset({1, 2}))),)),
                    )
                ),
            ),
        )
    )


def test_rule_flag_unknown_defaults_to_the_policys(tmp_path: Path) -> None:
    data = policy_data({"family": "DES"}, {"family": "RC4"}, flag_unknown=True)
    data["rules"][0]["flag_unknown"] = False
    policy = load_policy(write(tmp_path / "p.json", data), REGISTRY)
    assert [rule.flag_unknown for rule in policy.rules] == [False, True]
    default = load_policy(
        write(tmp_path / "q.json", policy_data({"family": "DES"})), REGISTRY
    )
    assert default.rules[0].flag_unknown is False


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ('{"name": ', "invalid JSON: Expecting value (line 1, column 10)"),
        (b"\xff", "not valid UTF-8: "),
    ],
)
def test_read_errors(tmp_path: Path, text: str | bytes, message: str) -> None:
    path = tmp_path / "bad.json"
    if isinstance(text, bytes):
        path.write_bytes(text)
    else:
        path.write_text(text)
    with pytest.raises(PolicyError) as e:
        load_policy(path, REGISTRY)
    assert str(e.value).startswith(f"'{path}': {message}")


def test_read_error_of_a_directory(tmp_path: Path) -> None:
    with pytest.raises(PolicyError) as e:
        load_policy(tmp_path, REGISTRY)
    assert str(e.value) == f"'{tmp_path}': Is a directory"


def test_schema_errors_name_the_file(tmp_path: Path) -> None:
    path = write(tmp_path / "p.json", {"name": "p", "description": "D"})
    with pytest.raises(PolicyError) as e:
        load_policy(path, REGISTRY)
    assert str(e.value) == f"'{path}': missing 'rules'"


@pytest.mark.parametrize(
    ("when", "expected"),
    [
        (
            {"algorithm": "AES-999"},
            "rules.0.when.algorithm: unknown algorithm 'AES-999'",
        ),
        ({"family": "Rot13"}, "rules.0.when.family: unknown family 'Rot13'"),
        (
            {"family": "SHA-256"},
            "rules.0.when.family: 'SHA-256' is a variant of 'SHA-2', not a family",
        ),
        ({"curve": "X25519"}, "rules.0.when.curve: unknown curve 'X25519'"),
        ({"group": "modp1"}, "rules.0.when.group: unknown group 'modp1'"),
        ({"hash": "AES"}, "rules.0.when.hash: unknown hash 'AES'"),
        ({"hash": "Rot13"}, "rules.0.when.hash: unknown hash 'Rot13'"),
        (
            {"mode": "xyz"},
            "rules.0.when.mode: must be one of: " + ", ".join(vocabulary.MODES),
        ),
        (
            {"basis": "magic"},
            "rules.0.when.basis: must be one of: " + ", ".join(vocabulary.BASES),
        ),
        ({"version": "4.0"}, "rules.0.when.version: '4.0' is not a protocol version"),
        (
            {"family": ["DES", "Rot13"]},
            "rules.0.when.family.1: unknown family 'Rot13'",
        ),
        (
            {"family": {"not": "Rot13"}},
            "rules.0.when.family.not: unknown family 'Rot13'",
        ),
        (
            {"family": {"not": ["DES", "Rot13"]}},
            "rules.0.when.family.not.1: unknown family 'Rot13'",
        ),
        (
            {"any": [{"family": "DES"}, {"algorithm": "Rot13"}]},
            "rules.0.when.any.1.algorithm: unknown algorithm 'Rot13'",
        ),
    ],
)
def test_semantic_errors(tmp_path: Path, when: dict[str, Any], expected: str) -> None:
    path = write(tmp_path / "p.json", policy_data(when))
    with pytest.raises(PolicyError) as e:
        load_policy(path, REGISTRY)
    assert str(e.value) == f"'{path}': {expected}"


def test_any_text_for_library_module_and_symbol(tmp_path: Path) -> None:
    data = policy_data({"library": "Anything", "module": "a/b", "symbol": "X.Y"})
    load_policy(write(tmp_path / "p.json", data), REGISTRY)


def test_duplicate_rule_id(tmp_path: Path) -> None:
    data = policy_data({"family": "DES"}, {"family": "RC4"}, {"family": "MD5"})
    data["rules"][2]["id"] = "R0"
    path = write(tmp_path / "p.json", data)
    with pytest.raises(PolicyError) as e:
        load_policy(path, REGISTRY)
    assert str(e.value) == f"'{path}': rules.2.id: 'R0' is used by another rule"


def test_policies_with_the_same_name(tmp_path: Path) -> None:
    first = write(tmp_path / "a.json", policy_data({"family": "DES"}, name="legacy"))
    second = write(tmp_path / "b.json", policy_data({"family": "RC4"}, name="legacy"))
    with pytest.raises(PolicyError) as e:
        load_policies([first, second], REGISTRY)
    assert str(e.value) == f"'{second}': name: another policy is also named 'legacy'"
    loaded = load_policies([first, POLICIES / "ecc-128.json"], REGISTRY)
    assert [p.name for p in loaded] == ["legacy", "ecc-128"]
