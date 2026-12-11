import functools
import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

from cryptogrep import policy as policy_module
from cryptogrep import vocabulary
from cryptogrep.catalog import Catalog
from cryptogrep.classification import Classification, Unknown, columns
from cryptogrep.model import Finding, LocalOrigin, Location, SourceFile, Symbol
from cryptogrep.policy import (
    UNCLASSIFIED,
    AnyOf,
    Checker,
    Conditions,
    Fact,
    Flag,
    Leaf,
    Number,
    Policy,
    PolicyError,
    PolicyResult,
    Status,
    Text,
    Truth,
    _conditions_truth,
    _leaf,
    evaluate,
    facts,
    load_policies,
    load_policy,
)
from cryptogrep.registry import default_registry
from cryptogrep.scanner import BUILTIN_CATALOGS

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


def test_readme_example_policy_loads(tmp_path: Path) -> None:
    readme = (Path(__file__).parents[1] / "README.md").read_text()
    blocks = re.findall(r"```json\n(.*?)\n```", readme, re.DOTALL)
    (text,) = [b for b in blocks if '"name": "cnsa-like"' in b]
    data = json.loads(text)
    policy = load_policy(write(tmp_path / "p.json", data), REGISTRY)
    assert policy.name == "cnsa-like"
    assert [rule.id for rule in policy.rules] == [
        "QUANTUM-VULNERABLE",
        "RSA-3072",
        "AES-256",
        "SHA-384",
    ]
    aead_aes_128: dict[str, Fact] = {
        "basis": "symmetric",
        "primitive": "aead",
        "security_bits": 128,
        "key_bits": None,
        "algorithm": None,
        "quantum_safe": True,
    }
    result = evaluate(policy, aead_aes_128)
    assert result.status is Status.VIOLATION
    assert [rule_result.rule.id for rule_result in result.rules] == ["AES-256"]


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


# Evaluation


def make_finding(
    data: dict[str, Any] | None,
    library: str = "crypto",
    module: str = "crypto/x",
    symbol: str = "X",
    line: int = 1,
) -> Finding:
    classification = None if data is None else Classification.from_data(data)
    if classification is not None:
        classification = classification.as_found()
    file = SourceFile(Path("/src/a.go"), LocalOrigin())
    return Finding(
        location=Location(file, line, 1, line, 5),
        root=Path("/src"),
        text=symbol,
        library=library,
        module=module,
        symbol=symbol,
        classification=classification,
        columns=columns(classification, REGISTRY),
    )


@functools.cache
def go_catalog() -> Catalog:
    catalog = Catalog()
    catalog.add_dirs([BUILTIN_CATALOGS / "go"])
    return catalog


def go_finding(module: str, symbol: str) -> Finding:
    (hit,) = go_catalog().lookup(Symbol(symbol, frozenset({module})))
    file = SourceFile(Path("/src/a.go"), LocalOrigin())
    return Finding(
        location=Location(file, 1, 1, 1, 5),
        root=Path("/src"),
        text=symbol,
        library=hit.library,
        module=hit.module,
        symbol=hit.symbol,
        classification=hit.classification,
        columns=hit.columns,
    )


@functools.cache
def shipped() -> dict[str, Policy]:
    return {
        name: load_policy(POLICIES / f"{name}.json", REGISTRY)
        for name in ("legacy", "ecc-128", "quantum-vulnerable")
    }


def custom(when: dict[str, Any], tmp_path: Path, **changes: object) -> Policy:
    return load_policy(
        write(tmp_path / "c.json", policy_data(when, **changes)), REGISTRY
    )


T, U, F = Truth.TRUE, Truth.UNKNOWN, Truth.FALSE


def test_kleene_and_or(tmp_path: Path) -> None:
    def truth(when: dict[str, Any], fact: dict[str, Fact]) -> Truth:
        policy = custom(when, tmp_path)
        return _conditions_truth(policy.rules[0].when, fact)[0]

    yes, maybe, no = "DES", Unknown("set-elsewhere"), "RC4"
    both = {"family": "DES", "mode": "cbc"}
    assert truth(both, {"family": yes, "mode": maybe}) is U  # TRUE and UNKNOWN
    assert truth(both, {"family": no, "mode": maybe}) is F  # FALSE and UNKNOWN
    either = {"any": [{"family": "DES"}, {"mode": "cbc"}]}
    assert truth(either, {"family": yes, "mode": maybe}) is T  # TRUE or UNKNOWN
    assert truth(either, {"family": no, "mode": maybe}) is U  # FALSE or UNKNOWN


POSITIVE = Text(frozenset({"a"}))
NEGATED = Text(frozenset({"a"}), negated=True)
NUMBER = Number(lt=112)
ONLY_NOT = Number(excluded=frozenset({80}))
FLAG = Flag(False)


@pytest.mark.parametrize(
    ("condition", "matching", "other", "expected"),
    [
        # all-match set, some-match set, no-match set, Unknown, absent
        (POSITIVE, "a", "b", (T, F, T, U, F, U, F)),
        (NEGATED, "a", "b", (F, T, F, U, T, U, T)),
        (NUMBER, 80, 128, (T, F, T, U, F, U, F)),
        (ONLY_NOT, 80, 128, (F, T, F, U, T, U, T)),
        (FLAG, False, True, (T, F, T, U, F, U, F)),
    ],
)
def test_condition_truth_table(
    condition: Leaf, matching: str | int, other: str | int, expected: tuple[Truth, ...]
) -> None:
    facts: list[Fact] = [
        matching,
        other,
        frozenset({matching}),
        frozenset({matching, other}),
        frozenset({other}),
        Unknown("runtime-value"),
        None,
    ]
    assert tuple(_leaf(condition, fact) for fact in facts) == expected


def test_number_object_with_comparison_and_not_is_false_when_absent() -> None:
    assert _leaf(Number(lt=112, excluded=frozenset({80})), None) is F
    assert _leaf(Number(values=frozenset({80})), None) is F


def test_facts_of_an_unclassified_finding() -> None:
    found = facts(make_finding(None, "L", "m", "S"), REGISTRY)
    assert found.pop("library") == "L"
    assert found.pop("module") == "m"
    assert found.pop("symbol") == "S"
    assert set(found.values()) == {Unknown("unclassified")}
    assert "algorithm" in found and "quantum_safe" in found


def test_facts_of_a_library_finding() -> None:
    found = facts(make_finding({}), REGISTRY)
    assert {k for k, v in found.items() if v is not None} == {
        "library",
        "module",
        "symbol",
    }


def test_registry_fixes_parameters() -> None:
    def fact(data: dict[str, Any], name: str) -> Fact:
        return facts(make_finding(data), REGISTRY)[name]

    assert fact({"algorithm": "X25519"}, "curve") == "Curve25519"
    assert fact({"algorithm": "RSAES-PKCS1"}, "padding") == "pkcs1v15"
    assert fact({"algorithm": "3DES-3KEY"}, "key_bits") == 168
    # The classification's own value wins.
    assert fact({"algorithm": "3DES-3KEY", "key_bits": 112}, "key_bits") == 112
    assert fact({"algorithm": "AES"}, "mode") is None


def test_fixed_parameter_of_a_set_of_algorithms(tmp_path: Path) -> None:
    def curve(algorithms: list[str]) -> Fact:
        return facts(make_finding({"algorithm": algorithms}), REGISTRY)["curve"]

    assert curve(["X25519", "X448"]) == frozenset({"Curve25519", "Curve448"})
    mixed = curve(["X25519", "ECDH"])
    assert mixed == frozenset({"Curve25519", None})
    policy = custom({"curve": "Curve25519"}, tmp_path)
    assert _conditions_truth(policy.rules[0].when, {"curve": mixed})[0] is U


def test_related_material_with_an_algorithm() -> None:
    found = facts(go_finding("crypto/x509", "ParsePKCS1PrivateKey"), REGISTRY)
    assert found["family"] == "RSA"
    assert found["basis"] == "integer-factorization"
    assert found["quantum_safe"] is False
    assert found["security_bits"] == Unknown("runtime-value")


def test_gost_quantum_safety_follows_the_primitive() -> None:
    hash = facts(make_finding({"algorithm": "GOST", "primitive": "hash"}), REGISTRY)
    sign = facts(
        make_finding({"algorithm": "GOST", "primitive": "signature"}), REGISTRY
    )
    assert (hash["quantum_safe"], hash["basis"]) == (True, "symmetric")
    assert (sign["quantum_safe"], sign["basis"]) == (False, "elliptic-curve")


NCY = Unknown("not-captured-yet")
SET_ELSEWHERE = Unknown("set-elsewhere")
RUNTIME = Unknown("runtime-value")
OK = ("ok", {})
VIOLATION = "violation"
QV = (VIOLATION, ["QUANTUM-VULNERABLE"])
ECC = (VIOLATION, ["ECC-128"])
KEY = {"asset_type": "related-crypto-material"}
# The legacy rules that name `family` or `algorithm`.
BY_NAME = [
    "TDEA",
    "SKIPJACK",
    "DSA",
    "RSA-PKCS1V15-ENCRYPTION",
    "BROKEN-HASH",
    "BROKEN-CIPHER",
]

Expected = tuple[str, Any]
GO = "go"


def unknown_by_name(fact: Fact, low: Fact) -> dict[str, dict[str, Fact]]:
    """legacy's undecided rules when family, algorithm and strength are unknown."""
    return {
        "LOW-STRENGTH": {"security_bits": low},
        **{rule: {"family": fact} for rule in BY_NAME},
        "SMALL-BLOCK": {"family": fact, "algorithm": fact},
    }


# (number, finding, legacy, ecc-128, quantum-vulnerable). A finding is a
# (module, symbol) of the shipped Go classification or literal data.
WORKED_EXAMPLES: list[tuple[int | str, object, Expected, Expected, Expected]] = [
    (
        1,
        ("crypto/des", "NewCipher"),
        (VIOLATION, ["LOW-STRENGTH", "BROKEN-CIPHER"]),
        OK,
        OK,
    ),
    (2, ("crypto/des", "NewTripleDESCipher"), (VIOLATION, ["TDEA"]), OK, OK),
    (
        3,
        {"algorithm": "Blowfish", "key_bits": {"unknown": "runtime-value"}},
        (VIOLATION, ["SMALL-BLOCK"]),
        OK,
        OK,
    ),
    (
        4,
        {"algorithm": "CAST5", "key_bits": 40},
        (VIOLATION, ["LOW-STRENGTH", "SMALL-BLOCK"]),
        OK,
        OK,
    ),
    (5, ("crypto/md5", "Sum"), (VIOLATION, ["BROKEN-HASH"]), OK, OK),
    (6, ("crypto/sha1", "Sum"), OK, OK, OK),
    (7, ("crypto/rc4", "NewCipher"), (VIOLATION, ["BROKEN-CIPHER"]), OK, OK),
    (
        8,
        ("crypto/rsa", "SignPKCS1v15"),
        (
            "unknown",
            {
                "LOW-STRENGTH": {"security_bits": SET_ELSEWHERE},
                "SHA1-SIGNATURE": {"hash": Unknown("not-captured-yet", 3)},
            },
        ),
        OK,
        QV,
    ),
    (
        9,
        {
            "algorithm": "RSASSA-PKCS1",
            "key_bits": 2048,
            "hash": "SHA-1",
            "operation": "sign",
        },
        (VIOLATION, ["SHA1-SIGNATURE"]),
        OK,
        QV,
    ),
    (
        10,
        ("crypto/rsa", "GenerateKey"),
        (
            "unknown",
            {"LOW-STRENGTH": {"security_bits": Unknown("not-captured-yet", 2)}},
        ),
        OK,
        QV,
    ),
    (
        "10 (phase 8)",
        {"algorithm": "RSA", "key_bits": 1024, "operation": "generate-key"},
        (VIOLATION, ["LOW-STRENGTH"]),
        OK,
        QV,
    ),
    (
        11,
        ("crypto/rsa", "EncryptPKCS1v15"),
        (VIOLATION, ["RSA-PKCS1V15-ENCRYPTION"]),
        OK,
        QV,
    ),
    (
        12,
        ("crypto/x509", "ParsePKCS1PrivateKey"),
        ("unknown", {"LOW-STRENGTH": {"security_bits": RUNTIME}}),
        OK,
        QV,
    ),
    (13, ("crypto/dsa", "Sign"), (VIOLATION, ["DSA"]), OK, QV),
    (14, ("crypto/ed25519", "Sign"), OK, ECC, QV),
    (
        15,
        ("crypto/ecdsa", "Sign"),
        (
            "unknown",
            {
                "LOW-STRENGTH": {"security_bits": SET_ELSEWHERE},
                "SHA1-SIGNATURE": {"hash": SET_ELSEWHERE},
            },
        ),
        ("unknown", {"ECC-128": {"security_bits": SET_ELSEWHERE}}),
        QV,
    ),
    # Q1c: domain parameters on a classical curve or group are not quantum-safe.
    (16, ("crypto/elliptic", "P256"), OK, ECC, QV),
    (17, ("crypto/elliptic", "P224"), OK, ECC, QV),
    (
        18,
        KEY | {"related_material": "domain-parameters", "curve": "P-192"},
        (VIOLATION, ["LOW-STRENGTH"]),
        ECC,
        QV,
    ),
    (
        19,
        KEY | {"related_material": "domain-parameters", "group": "dh2048_256"},
        OK,
        OK,
        QV,
    ),
    # The plan expected legacy `ok`; the family and algorithm of a key whose
    # algorithm is set elsewhere are unknown, so the rules naming them are.
    (
        20,
        KEY
        | {
            "related_material": "private-key",
            "algorithm": {"unknown": "set-elsewhere"},
            "curve": "P-256",
        },
        (
            "unknown",
            {
                **{rule: {"family": SET_ELSEWHERE} for rule in BY_NAME},
                "SMALL-BLOCK": {"family": SET_ELSEWHERE, "algorithm": SET_ELSEWHERE},
            },
        ),
        ECC,
        QV,
    ),
    (
        21,
        ("crypto/cipher", "NewGCM"),
        (
            "unknown",
            unknown_by_name(
                Unknown("not-captured-yet", 1), Unknown("not-captured-yet", 1)
            ),
        ),
        (
            "unknown",
            {
                "ECC-128": {
                    "basis": Unknown("not-captured-yet", 1),
                    "security_bits": Unknown("not-captured-yet", 1),
                }
            },
        ),
        (
            "unknown",
            {"QUANTUM-VULNERABLE": {"quantum_safe": Unknown("not-captured-yet", 1)}},
        ),
    ),
    (
        22,
        ("crypto/aes", "NewCipher"),
        ("unknown", {"LOW-STRENGTH": {"security_bits": RUNTIME}}),
        OK,
        OK,
    ),
    (23, {"algorithm": "NaCl-box", "operation": "encrypt"}, OK, ECC, QV),
    (24, {"algorithm": "BLS", "curve": "BLS12-381", "operation": "sign"}, OK, ECC, QV),
    (
        25,
        {"algorithm": "GOSTR3410-2012", "curve": "CryptoPro-A", "operation": "sign"},
        OK,
        ECC,
        QV,
    ),
    (
        26,
        {"algorithm": "GOSTR3410-2012", "curve": "TC26-512-A", "operation": "sign"},
        OK,
        OK,
        QV,
    ),
    (27, {"algorithm": "VKO-GOSTR3410-2012", "curve": "TC26-256-A"}, OK, ECC, QV),
    (28, {"algorithm": "GOST", "primitive": "hash", "operation": "hash"}, OK, OK, OK),
    (
        29,
        {"algorithm": "GOST", "primitive": "signature", "operation": "sign"},
        OK,
        OK,
        QV,
    ),
    (
        30,
        {"algorithm": "GOST28147", "operation": "encrypt"},
        (VIOLATION, ["SMALL-BLOCK"]),
        OK,
        OK,
    ),
    (31, {"algorithm": "X-Wing", "operation": "encapsulate"}, OK, OK, OK),
    (
        32,
        {
            "algorithm": ["ECDSA", "RSASSA-PKCS1"],
            "operation": "sign",
            "curve": {"unknown": "set-elsewhere"},
            "key_bits": {"unknown": "set-elsewhere"},
        },
        ("unknown", {"LOW-STRENGTH": {"security_bits": SET_ELSEWHERE}}),
        (
            "unknown",
            {
                "ECC-128": {
                    "basis": frozenset({"elliptic-curve", "integer-factorization"}),
                    "security_bits": SET_ELSEWHERE,
                }
            },
        ),
        QV,
    ),
    (
        34,
        {
            "asset_type": "protocol",
            "protocol": "tls",
            "version": {"unknown": "selected-by-argument", "argument": 2},
            "operation": "configure",
        },
        ("unknown", {"OLD-TLS": {"version": Unknown("not-captured-yet", 2)}}),
        OK,
        OK,
    ),
    (
        "34 (phase 8)",
        {
            "asset_type": "protocol",
            "protocol": "tls",
            "version": "1.0",
            "operation": "configure",
        },
        (VIOLATION, ["OLD-TLS"]),
        OK,
        OK,
    ),
    (35, ("crypto/rand", "Read"), OK, OK, OK),
    (36, {}, OK, OK, OK),
    (37, ("crypto/hmac", "Equal"), OK, OK, OK),
    (
        38,
        None,
        (
            "unknown",
            {
                "LOW-STRENGTH": {"security_bits": UNCLASSIFIED},
                **{rule: {"family": UNCLASSIFIED} for rule in BY_NAME[:3]},
                "SHA1-SIGNATURE": {"operation": UNCLASSIFIED, "hash": UNCLASSIFIED},
                **{rule: {"family": UNCLASSIFIED} for rule in BY_NAME[3:]},
                "SMALL-BLOCK": {"family": UNCLASSIFIED, "algorithm": UNCLASSIFIED},
                "OLD-TLS": {"protocol": UNCLASSIFIED, "version": UNCLASSIFIED},
            },
        ),
        (
            "unknown",
            {"ECC-128": {"basis": UNCLASSIFIED, "security_bits": UNCLASSIFIED}},
        ),
        ("unknown", {"QUANTUM-VULNERABLE": {"quantum_safe": UNCLASSIFIED}}),
    ),
    (
        39,
        {
            "algorithm": "HPKE",
            "curve": {"unknown": "set-elsewhere"},
            "operation": "encrypt",
        },
        ("unknown", {"LOW-STRENGTH": {"security_bits": SET_ELSEWHERE}}),
        ("unknown", {"ECC-128": {"security_bits": SET_ELSEWHERE}}),
        QV,
    ),
]


def outcome(result: PolicyResult) -> Expected:
    if result.status is Status.VIOLATION:
        return (VIOLATION, [r.rule.id for r in result.rules])
    return (
        result.status.value,
        {r.rule.id: dict(r.unknown) for r in result.rules},
    )


def order(result: PolicyResult) -> list[tuple[str, list[str]]]:
    return [(r.rule.id, list(r.unknown)) for r in result.rules]


@pytest.mark.parametrize(
    ("number", "finding", "legacy", "ecc", "quantum"),
    WORKED_EXAMPLES,
    ids=[str(row[0]) for row in WORKED_EXAMPLES],
)
def test_worked_examples(
    number: object, finding: object, legacy: Expected, ecc: Expected, quantum: Expected
) -> None:
    if isinstance(finding, tuple):
        found = go_finding(*finding)
    else:
        assert finding is None or isinstance(finding, dict)
        found = make_finding(finding)
    fact = facts(found, REGISTRY)
    results = [evaluate(policy, fact) for policy in shipped().values()]
    assert [outcome(r) for r in results] == [legacy, ecc, quantum]
    # The undecided rules are in file order, their facts in condition order.
    for result, expected in zip(results, (legacy, ecc, quantum), strict=True):
        if expected[0] == "unknown":
            assert order(result) == [
                (rule, list(undecided)) for rule, undecided in expected[1].items()
            ]


def test_x25519_matches_its_registry_curve(tmp_path: Path) -> None:
    # Row 33: the curve X25519 fixes counts as a fact (Q2).
    policy = custom({"curve": "Curve25519"}, tmp_path)
    finding = make_finding({"algorithm": "X25519"})
    assert finding.columns.algorithm == "X25519"
    assert evaluate(policy, facts(finding, REGISTRY)).status is Status.VIOLATION


def test_unknown_rule_records_facts_in_condition_order(tmp_path: Path) -> None:
    policy = custom({"mode": "cbc", "family": "AES", "key_bits": 128}, tmp_path)
    fact: dict[str, Fact] = {
        "mode": Unknown("set-elsewhere"),
        "family": "AES",
        "key_bits": Unknown("runtime-value"),
    }
    (rule,) = evaluate(policy, fact).rules
    assert list(rule.unknown.items()) == [
        ("mode", Unknown("set-elsewhere")),
        ("key_bits", Unknown("runtime-value")),
    ]


def test_any_records_the_facts_of_its_unknown_branches(tmp_path: Path) -> None:
    when = {"any": [{"mode": "cbc"}, {"family": "DES"}, {"curve": "P-256"}]}
    policy = custom(when, tmp_path)
    fact: dict[str, Fact] = {"mode": RUNTIME, "family": "AES", "curve": SET_ELSEWHERE}
    (rule,) = evaluate(policy, fact).rules
    assert dict(rule.unknown) == {"mode": RUNTIME, "curve": SET_ELSEWHERE}


def test_flagged(tmp_path: Path) -> None:
    fact: dict[str, Fact] = {"family": "DES", "mode": RUNTIME}
    violation = custom({"family": "DES"}, tmp_path)
    assert evaluate(violation, fact).flagged
    undecided = {"mode": "cbc"}
    assert not evaluate(custom(undecided, tmp_path), fact).flagged
    assert evaluate(custom(undecided, tmp_path, flag_unknown=True), fact).flagged
    data = policy_data(undecided)
    data["rules"][0]["flag_unknown"] = True
    path = write(tmp_path / "r.json", data)
    assert evaluate(load_policy(path, REGISTRY), fact).flagged
    data = policy_data(undecided, flag_unknown=True)
    data["rules"][0]["flag_unknown"] = False
    path = write(tmp_path / "s.json", data)
    assert not evaluate(load_policy(path, REGISTRY), fact).flagged


# Checker and JSON


def test_checker_evaluates_each_policy_in_order() -> None:
    policies = list(shipped().values())
    checker = Checker(policies, REGISTRY)
    results = checker.results(go_finding("crypto/md5", "Sum"))
    assert [r.policy.name for r in results] == [
        "legacy",
        "ecc-128",
        "quantum-vulnerable",
    ]
    assert [r.status for r in results] == [Status.VIOLATION, Status.OK, Status.OK]


def test_checker_caches_by_symbol_and_classification(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []
    original = policy_module.evaluate

    def counting(policy: Policy, fact: Mapping[str, Fact]) -> PolicyResult:
        calls.append(policy.name)
        return original(policy, fact)

    monkeypatch.setattr(policy_module, "evaluate", counting)
    checker = Checker([shipped()["legacy"]], REGISTRY)
    first = make_finding({"algorithm": "MD5"}, line=1)
    second = make_finding({"algorithm": "MD5"}, line=7)
    assert checker.results(first) == checker.results(second)
    assert calls == ["legacy"]
    checker.results(make_finding({"algorithm": "MD4"}, line=1))
    assert calls == ["legacy", "legacy"]


def test_checker_keeps() -> None:
    checker = Checker([shipped()["legacy"]], REGISTRY)
    md5 = go_finding("crypto/md5", "Sum")
    aes = go_finding("crypto/aes", "NewCipher")
    sha1 = go_finding("crypto/sha1", "Sum")
    violation, unknown = {Status.VIOLATION}, {Status.UNKNOWN}
    assert checker.keeps(md5, violation) and not checker.keeps(md5, unknown)
    assert checker.keeps(aes, unknown) and not checker.keeps(aes, violation)
    assert checker.keeps(md5, violation | unknown)
    assert checker.keeps(aes, violation | unknown)
    assert not checker.keeps(sha1, violation | unknown)


def test_checker_flagged(tmp_path: Path) -> None:
    lenient = Checker([shipped()["legacy"]], REGISTRY)
    strict = Checker([custom({"family": "AES"}, tmp_path, flag_unknown=True)], REGISTRY)
    aes = go_finding("crypto/aes", "NewCipher")
    assert lenient.flagged(go_finding("crypto/md5", "Sum"))
    assert not lenient.flagged(aes)
    assert strict.flagged(make_finding(None))


def test_policy_result_json() -> None:
    legacy, ecc, _ = shipped().values()
    tdea = evaluate(
        legacy, facts(go_finding("crypto/des", "NewTripleDESCipher"), REGISTRY)
    )
    assert tdea.to_dict() == {
        "policy": "legacy",
        "status": "violation",
        "rules": [
            {
                "id": "TDEA",
                "message": "Triple DES (TDEA) is disallowed for encryption and "
                "allowed only to decrypt legacy data.",
            }
        ],
    }
    ecdsa = evaluate(ecc, facts(go_finding("crypto/ecdsa", "Sign"), REGISTRY))
    assert ecdsa.to_dict() == {
        "policy": "ecc-128",
        "status": "unknown",
        "rules": [
            {
                "id": "ECC-128",
                "unknown": {"security_bits": {"unknown": "set-elsewhere"}},
            }
        ],
    }
    rsa = evaluate(legacy, facts(go_finding("crypto/rsa", "GenerateKey"), REGISTRY))
    assert rsa.to_dict()["rules"] == [
        {
            "id": "LOW-STRENGTH",
            "unknown": {
                "security_bits": {"unknown": "not-captured-yet", "argument": 2}
            },
        }
    ]
    either = make_finding(
        {
            "algorithm": ["RSASSA-PKCS1", "ECDSA"],
            "curve": {"unknown": "set-elsewhere"},
            "key_bits": {"unknown": "set-elsewhere"},
        }
    )
    assert evaluate(ecc, facts(either, REGISTRY)).to_dict()["rules"] == [
        {
            "id": "ECC-128",
            "unknown": {
                "basis": ["elliptic-curve", "integer-factorization"],
                "security_bits": {"unknown": "set-elsewhere"},
            },
        }
    ]
    unclassified = evaluate(ecc, facts(make_finding(None), REGISTRY))
    assert unclassified.to_dict()["rules"] == [
        {
            "id": "ECC-128",
            "unknown": {
                "basis": {"unknown": "unclassified"},
                "security_bits": {"unknown": "unclassified"},
            },
        }
    ]
    ok = evaluate(ecc, facts(go_finding("crypto/md5", "Sum"), REGISTRY))
    assert ok.to_dict() == {"policy": "ecc-128", "status": "ok"}


def test_policy_result_json_drops_absent_members_of_a_set(tmp_path: Path) -> None:
    policy = custom({"curve": "Curve25519"}, tmp_path)
    finding = make_finding({"algorithm": ["X25519", "ECDH"]})
    assert evaluate(policy, facts(finding, REGISTRY)).to_dict()["rules"] == [
        {"id": "R0", "unknown": {"curve": ["Curve25519"]}}
    ]
