import dataclasses
import functools
import json
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import pytest
from source_paths import SRC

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
from cryptogrep.registry import ALGORITHMS, Registry, default_registry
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
                "RSA-X931",
                "SHA1-SIGNATURE",
                "RSA-PKCS1V15-ENCRYPTION",
                "BROKEN-HASH",
                "BROKEN-CIPHER",
                "WITHDRAWN-RNG",
                "SMALL-BLOCK",
                "OLD-TLS",
                "UNSIGNED-JWT",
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


def test_description_and_sources_are_loaded(tmp_path: Path) -> None:
    data = policy_data({"family": "DES"}, {"family": "RC4"}, source="S")
    data["rules"][0]["source"] = "R"
    policy = load_policy(write(tmp_path / "p.json", data), REGISTRY)
    assert policy.description == "D"
    assert policy.source == "S"
    assert [rule.source for rule in policy.rules] == ["R", None]
    plain = load_policy(
        write(tmp_path / "q.json", policy_data({"family": "DES"})), REGISTRY
    )
    assert plain.source is None


def test_shipped_policy_sources() -> None:
    legacy = load_policy(POLICIES / "legacy.json", REGISTRY)
    assert legacy.description.startswith("Legacy algorithms")
    assert legacy.source == "https://doi.org/10.6028/NIST.SP.800-131Ar2"
    tdea = next(rule for rule in legacy.rules if rule.id == "TDEA")
    assert tdea.source == "SP 800-131A Rev. 2, Table 1"


def test_old_tls_cites_the_rfcs_that_deprecate_ssl() -> None:
    data = json.loads((POLICIES / "legacy.json").read_text())
    (old_tls,) = [rule for rule in data["rules"] if rule["id"] == "OLD-TLS"]
    assert "RFC 6176" in old_tls["source"] and "RFC 7568" in old_tls["source"]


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
    # The example flags only on evidence.
    assert not any(rule.flag_unknown for rule in policy.rules)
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
    with pytest.raises(OSError) as error:
        tmp_path.read_bytes()
    with pytest.raises(PolicyError) as e:
        load_policy(tmp_path, REGISTRY)
    assert str(e.value) == f"'{tmp_path}': {error.value.strerror}"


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
    file = SourceFile(SRC / "a.go", LocalOrigin())
    return Finding(
        location=Location(file, line, 1, line, 5),
        root=SRC,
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
    file = SourceFile(SRC / "a.go", LocalOrigin())
    return Finding(
        location=Location(file, 1, 1, 1, 5),
        root=SRC,
        text=symbol,
        library=hit.library,
        module=hit.module,
        symbol=hit.symbol,
        classification=hit.classification,
        columns=columns(hit.classification, REGISTRY),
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
NOT_STATED = Unknown("not-stated")
RUNTIME = Unknown("runtime-value")


def test_kleene_and_or(tmp_path: Path) -> None:
    def truth(when: dict[str, Any], fact: dict[str, Fact]) -> Truth:
        policy = custom(when, tmp_path)
        return _conditions_truth(policy.rules[0].when, fact)[0]

    yes, maybe, no = "DES", Unknown("set-elsewhere"), "RC4"
    both = {"family": "DES", "operation": "encrypt"}
    assert truth(both, {"family": yes, "operation": maybe}) is U  # TRUE and UNKNOWN
    assert truth(both, {"family": no, "operation": maybe}) is F  # FALSE and UNKNOWN
    either = {"any": [{"family": "DES"}, {"operation": "encrypt"}]}
    assert truth(either, {"family": yes, "operation": maybe}) is T  # TRUE or UNKNOWN
    assert truth(either, {"family": no, "operation": maybe}) is U  # FALSE or UNKNOWN


# The parameters of the user's decision "flag only on evidence", written out
# so that dropping one from `PARAMETERS` fails a test.
PARAMETER_NAMES = (
    "key_bits",
    "security_bits",
    "curve",
    "group",
    "mode",
    "padding",
    "hash",
)


@pytest.mark.parametrize("name", PARAMETER_NAMES)
def test_a_parameter_matches_only_when_known(name: str, tmp_path: Path) -> None:
    # Flag only on evidence: a condition on an unknown parameter, or on one
    # of several possible values, is false, also under `not`.
    value: dict[str, Any] = {
        "key_bits": 1024,
        "security_bits": 80,
        "curve": "P-192",
        "group": "dh2048_256",
        "mode": "ecb",
        "padding": "pkcs1v15",
        "hash": "SHA-1",
    }
    other: Fact = {"key_bits": 2048, "security_bits": 128}.get(name, "other")
    for when in ({name: value[name]}, {name: {"not": value[name]}}):
        conditions = custom(when, tmp_path).rules[0].when
        for fact in (RUNTIME, frozenset({value[name], other})):
            assert _conditions_truth(conditions, {name: fact}) == (F, {})
    conditions = custom({name: value[name]}, tmp_path).rules[0].when
    assert _conditions_truth(conditions, {name: value[name]})[0] is T
    assert _conditions_truth(conditions, {name: frozenset({value[name]})})[0] is T


@pytest.mark.parametrize("name", PARAMETER_NAMES)
def test_flag_unknown_leaves_an_undecided_parameter_unknown(
    name: str, tmp_path: Path
) -> None:
    value: dict[str, Any] = {
        "key_bits": 1024,
        "security_bits": 80,
        "curve": "P-192",
        "group": "dh2048_256",
        "mode": "ecb",
        "padding": "pkcs1v15",
        "hash": "SHA-1",
    }
    other: Fact = {"key_bits": 2048, "security_bits": 128}.get(name, "other")
    for when in ({name: value[name]}, {name: {"not": value[name]}}):
        conditions = custom(when, tmp_path).rules[0].when
        for fact in (NOT_STATED, RUNTIME, frozenset({value[name], other})):
            truth = _conditions_truth(conditions, {name: fact}, flag_unknown=True)
            assert truth == (U, {name: fact})


def test_flag_unknown_leaves_an_undecided_branch_of_any_unknown(
    tmp_path: Path,
) -> None:
    when = {"any": [{"hash": "SHA-1"}, {"family": "DES"}]}
    found = {"hash": NOT_STATED, "family": "RSA"}
    conditions = custom(when, tmp_path).rules[0].when
    assert _conditions_truth(conditions, found, flag_unknown=True) == (
        U,
        {"hash": NOT_STATED},
    )
    assert _conditions_truth(conditions, found) == (F, {})


def test_a_parameter_with_only_some_values_matching_is_false(
    tmp_path: Path,
) -> None:
    # A set of possible values is no evidence unless every value matches.
    policy = custom({"key_bits": {"lt": 2048}}, tmp_path)
    fact: dict[str, Fact] = {"key_bits": frozenset({1024, 2048})}
    assert evaluate(policy, fact).status is Status.OK
    assert evaluate(policy, {"key_bits": frozenset({512, 1024})}).status is (
        Status.VIOLATION
    )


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
    assert fact({"algorithm": "J-PAKE", "curve": "P-256"}, "key_bits") == 256
    assert fact({"algorithm": "FFDH", "group": "ffdhe2048"}, "key_bits") == 2048
    assert fact({"algorithm": "3DES-3KEY", "key_bits": 112}, "key_bits") == RUNTIME
    # A use that does not state a setting its algorithm takes leaves it
    # unknown; an algorithm only named uses no mode.
    assert fact({"algorithm": "AES", "operation": "encrypt"}, "mode") == NOT_STATED
    assert fact({"algorithm": "AES"}, "mode") is None


def test_fixed_parameter_of_a_set_of_algorithms(tmp_path: Path) -> None:
    def curve(algorithms: list[str]) -> Fact:
        return facts(make_finding({"algorithm": algorithms}), REGISTRY)["curve"]

    assert curve(["X25519", "X448"]) == frozenset({"Curve25519", "Curve448"})
    # ECDH takes a curve that the finding does not state.
    mixed = curve(["X25519", "ECDH"])
    assert mixed == NOT_STATED
    policy = custom({"curve": "Curve25519"}, tmp_path)
    assert _conditions_truth(policy.rules[0].when, {"curve": mixed})[0] is F


def test_related_material_with_an_algorithm() -> None:
    found = facts(go_finding("crypto/x509", "ParsePKCS1PrivateKey"), REGISTRY)
    assert found["family"] == "RSA"
    assert found["basis"] == "integer-factorization"
    assert found["quantum_safe"] is False
    assert found["security_bits"] == NOT_STATED


def test_gost_quantum_safety_is_the_variants() -> None:
    hash = facts(
        make_finding({"algorithm": "GOSTR3411-2012", "primitive": "hash"}), REGISTRY
    )
    sign = facts(
        make_finding({"algorithm": "GOSTR3410-94", "primitive": "signature"}),
        REGISTRY,
    )
    assert (hash["quantum_safe"], hash["basis"]) == (True, "symmetric")
    assert (sign["quantum_safe"], sign["basis"]) == (False, "finite-field")


def setting(data: dict[str, Any], name: str) -> Fact:
    return facts(make_finding(data), REGISTRY)[name]


@pytest.mark.parametrize(
    ("data", "name"),
    [
        # The algorithm takes the setting, the operation uses it, and the
        # finding does not say what it is.
        ({"algorithm": "RSA", "operation": "sign"}, "hash"),
        ({"algorithm": "RSA", "operation": "sign"}, "padding"),
        ({"algorithm": "RSA", "operation": "sign"}, "key_bits"),
        ({"algorithm": "ECDSA", "operation": "verify"}, "curve"),
        ({"algorithm": "AES", "operation": "encrypt"}, "padding"),
        ({"algorithm": "AES", "operation": "decrypt", "mode": "cbc"}, "padding"),
        ({"algorithm": "HMAC", "operation": "authenticate"}, "hash"),
        ({"algorithm": "FFDH", "operation": "derive-key"}, "group"),
        # A key belongs to every use: its length or curve applies.
        ({"algorithm": "RSA", "related_material": "public-key"}, "key_bits"),
        ({"algorithm": "EC", "related_material": "private-key"}, "curve"),
        # The operation may be one that uses it.
        ({"algorithm": "RSA", "operation": RUNTIME.to_dict()}, "hash"),
        ({"algorithm": "RSA", "operation": ["sign", "generate-key"]}, "hash"),
        # One algorithm of a set takes it.
        ({"algorithm": ["Ed25519", "ECDSA"], "operation": "sign"}, "hash"),
        # The variants with the stated hash fix the curve (Ed25519), so
        # the family still takes one.
        (
            {"algorithm": "EdDSA", "operation": "sign", "hash": "SHA-512"},
            "curve",
        ),
    ],
)
def test_a_setting_a_finding_does_not_state_is_unknown(
    data: dict[str, Any], name: str
) -> None:
    assert setting(data, name) == NOT_STATED


@pytest.mark.parametrize(
    ("data", "name"),
    [
        # The operation does not use it: a key is made, read or written.
        ({"algorithm": "RSA", "operation": "generate-key"}, "hash"),
        ({"algorithm": "RSA", "operation": "generate-key"}, "padding"),
        ({"algorithm": "ECDSA", "operation": "generate-key"}, "hash"),
        ({"algorithm": "AES", "operation": "generate-key"}, "mode"),
        (
            {
                "algorithm": "RSA",
                "related_material": "public-key",
                "operation": "parse",
            },
            "hash",
        ),
        # No operation: a key, or an algorithm only named.
        ({"algorithm": "RSA", "related_material": "public-key"}, "hash"),
        ({"algorithm": "EC"}, "hash"),
        # The algorithm does not take it.
        ({"algorithm": "AES", "operation": "encrypt"}, "hash"),
        ({"algorithm": "ECDH", "operation": "derive-key"}, "hash"),
        ({"algorithm": "RSA", "operation": "sign"}, "curve"),
        # A stated mode without padding (AES-GCM takes none).
        ({"algorithm": "AES", "operation": "encrypt", "mode": "gcm"}, "padding"),
        (
            {
                "algorithm": "AES",
                "operation": "encrypt",
                "mode": "gcm",
                "key_bits": 128,
            },
            "padding",
        ),
        ({"algorithm": "AES", "operation": "encrypt", "mode": "ctr"}, "padding"),
        # A known curve or group fixes the key length and excludes the other.
        ({"algorithm": "J-PAKE", "operation": "derive-key", "curve": "P-256"}, "group"),
        (
            {"algorithm": "J-PAKE", "operation": "derive-key", "group": "ffdhe2048"},
            "curve",
        ),
        # The registry cannot say what an unknown algorithm takes.
        (
            {
                "primitive": "block-cipher",
                "algorithm": RUNTIME.to_dict(),
                "operation": "encrypt",
            },
            "mode",
        ),
    ],
)
def test_a_setting_that_does_not_apply_is_absent(
    data: dict[str, Any], name: str
) -> None:
    assert setting(data, name) is None


def test_not_holds_only_for_a_setting_that_does_not_apply(tmp_path: Path) -> None:
    policy = custom({"family": "RSA", "padding": {"not": "oaep"}}, tmp_path)
    sign = facts(make_finding({"algorithm": "RSA", "operation": "sign"}), REGISTRY)
    keygen = {"algorithm": "RSA", "operation": "generate-key"}
    assert evaluate(policy, sign).status is Status.OK
    found = facts(make_finding(keygen), REGISTRY)
    assert evaluate(policy, found).status is Status.VIOLATION


def test_a_rules_flag_unknown_decides_for_settings(tmp_path: Path) -> None:
    found = facts(make_finding({"algorithm": "RSA", "operation": "sign"}), REGISTRY)
    data = policy_data({"hash": "SHA-1"}, flag_unknown=True)
    data["rules"].append(
        {"id": "OFF", "message": "M.", "when": {"hash": "MD5"}, "flag_unknown": False}
    )
    result = evaluate(load_policy(write(tmp_path / "p.json", data), REGISTRY), found)
    assert result.status is Status.UNKNOWN
    assert [(r.rule.id, dict(r.unknown)) for r in result.rules] == [
        ("R0", {"hash": NOT_STATED})
    ]
    off = custom({"hash": "SHA-1"}, tmp_path)
    assert evaluate(off, found).status is Status.OK


def status(policy: Policy, data: dict[str, Any]) -> Status:
    (result,) = Checker([policy], REGISTRY).results(make_finding(data))
    return result.status


UNKNOWN_CIPHER = {
    "primitive": "block-cipher",
    "algorithm": {"unknown": "selected-by-argument", "argument": 1},
    "operation": "encrypt",
}
UNKNOWN_AGREEMENT = {
    "primitive": "key-agreement",
    "algorithm": RUNTIME.to_dict(),
    "operation": "derive-key",
}
CHECKSUM = {"primitive": "non-cryptographic-hash", "algorithm": RUNTIME.to_dict()}
UNKNOWN_KEM = {
    "primitive": "kem",
    "algorithm": RUNTIME.to_dict(),
    "operation": "encapsulate",
}


@pytest.mark.parametrize(
    ("when", "data", "expected"),
    [
        # No block cipher is on an elliptic curve, but DES is weak.
        ({"basis": "elliptic-curve"}, UNKNOWN_CIPHER, Status.OK),
        ({"family": "DSA"}, UNKNOWN_CIPHER, Status.OK),
        ({"security_bits": {"lt": 112}}, UNKNOWN_CIPHER, Status.UNKNOWN),
        ({"family": "DES"}, UNKNOWN_CIPHER, Status.UNKNOWN),
        # Any of several primitives.
        (
            {"family": "DSA"},
            UNKNOWN_CIPHER | {"primitive": ["block-cipher", "signature"]},
            Status.UNKNOWN,
        ),
        # A known primitive is needed to rule algorithms out.
        (
            {"family": "DSA"},
            UNKNOWN_CIPHER | {"primitive": RUNTIME.to_dict()},
            (Status.UNKNOWN),
        ),
        # A stated basis rules out the others: Dual_EC_DRBG is no
        # symmetric RNG.
        (
            {"basis": "elliptic-curve"},
            {"primitive": "rng", "algorithm": RUNTIME.to_dict()},
            Status.UNKNOWN,
        ),
        (
            {"basis": "elliptic-curve"},
            {"primitive": "rng", "algorithm": RUNTIME.to_dict(), "basis": "symmetric"},
            Status.OK,
        ),
        # A family is a candidate besides its variants, which do not cover
        # all of it: AES in any mode, ECDH on P-192, HMAC with any hash.
        ({"algorithm": "AES"}, UNKNOWN_CIPHER, Status.UNKNOWN),
        ({"algorithm": "ECDH"}, UNKNOWN_AGREEMENT, Status.UNKNOWN),
        (
            {"family": "ECDH", "security_bits": {"lt": 112}},
            UNKNOWN_AGREEMENT,
            Status.UNKNOWN,
        ),
        (
            {"algorithm": "HMAC"},
            {"primitive": "mac", "algorithm": RUNTIME.to_dict()},
            Status.UNKNOWN,
        ),
        # A hybrid's variants combine its bases like the hybrid itself, so
        # they do not cover it either: ECDH-MLKEM on P-384 in HPKE.
        ({"algorithm": "ECDH-MLKEM"}, UNKNOWN_KEM, Status.UNKNOWN),
        ({"family": "ECDH-MLKEM", "curve": "P-521"}, UNKNOWN_KEM, Status.UNKNOWN),
        (
            {"family": "ECDH-MLKEM", "curve": "brainpoolP256r1"},
            UNKNOWN_KEM,
            Status.UNKNOWN,
        ),
        # A checksum (Go's hash.Hash32) is symmetric and quantum-safe.
        ({"family": "DSA"}, CHECKSUM, Status.OK),
        ({"quantum_safe": False}, CHECKSUM, Status.OK),
        ({"basis": "symmetric"}, CHECKSUM, Status.VIOLATION),
    ],
)
def test_flag_unknown_rules_out_algorithms_without_the_primitive(
    when: dict[str, Any], data: dict[str, Any], expected: Status, tmp_path: Path
) -> None:
    assert status(custom(when, tmp_path, flag_unknown=True), data) is expected


def test_flag_unknown_rules_out_nothing_if_no_algorithm_has_the_primitive(
    tmp_path: Path,
) -> None:
    data = json.loads(ALGORITHMS.read_text(encoding="utf-8"))
    families = {
        id: family
        for id, family in data["families"].items()
        if "non-cryptographic-hash" not in family["primitives"]
    }
    registry = Registry.from_data(data | {"families": families})
    policy = custom({"family": "DSA"}, tmp_path, flag_unknown=True)
    (result,) = Checker([policy], registry).results(make_finding(CHECKSUM))
    assert result.status is Status.UNKNOWN


@pytest.mark.parametrize(
    ("when", "data", "expected"),
    [
        # Unknown if it holds for some candidates: EC is a key agreement,
        # and AES has a mode.
        ({"curve": "P-192"}, UNKNOWN_AGREEMENT, Status.UNKNOWN),
        ({"family": "AES", "mode": "ecb"}, UNKNOWN_CIPHER, Status.UNKNOWN),
        ({"family": "AES", "mode": {"not": "gcm"}}, UNKNOWN_CIPHER, Status.UNKNOWN),
        # True if it holds for all of them: every block cipher is symmetric.
        ({"basis": "symmetric"}, UNKNOWN_CIPHER, Status.VIOLATION),
        # False if it holds for none of them.
        ({"basis": "lattice"}, UNKNOWN_CIPHER, Status.OK),
        # A stated setting is the same for every candidate.
        ({"curve": "P-256"}, UNKNOWN_AGREEMENT | {"curve": "P-256"}, Status.VIOLATION),
        ({"curve": "P-256"}, UNKNOWN_AGREEMENT | {"curve": "P-384"}, Status.OK),
        (
            {"family": "AES", "mode": "ecb"},
            UNKNOWN_CIPHER | {"mode": "ecb"},
            Status.UNKNOWN,
        ),
        ({"mode": "ecb"}, UNKNOWN_CIPHER | {"mode": "ecb"}, Status.VIOLATION),
        (
            {"key_bits": {"lt": 128}},
            UNKNOWN_CIPHER | {"key_bits": 64},
            Status.VIOLATION,
        ),
    ],
)
def test_flag_unknown_combines_a_rule_over_the_candidates(
    when: dict[str, Any], data: dict[str, Any], expected: Status, tmp_path: Path
) -> None:
    assert status(custom(when, tmp_path, flag_unknown=True), data) is expected


def test_flag_unknown_names_the_unknown_algorithm_for_a_combined_rule(
    tmp_path: Path,
) -> None:
    policy = custom({"family": "AES", "mode": "ecb"}, tmp_path, flag_unknown=True)
    (result,) = Checker([policy], REGISTRY).results(make_finding(UNKNOWN_CIPHER))
    assert [dict(r.unknown) for r in result.rules] == [
        {"algorithm": Unknown("selected-by-argument", 1)}
    ]


@pytest.mark.parametrize(
    ("when", "expected"),
    [
        # Without flag_unknown, an unknown algorithm's settings do not apply.
        ({"family": "AES", "mode": "ecb"}, Status.OK),
        ({"mode": {"not": "gcm"}}, Status.VIOLATION),
    ],
)
def test_without_flag_unknown_an_unknown_algorithm_takes_no_setting(
    when: dict[str, Any], expected: Status, tmp_path: Path
) -> None:
    assert status(custom(when, tmp_path), UNKNOWN_CIPHER) is expected


def test_without_flag_unknown_an_unknown_algorithm_leaves_a_rule_unknown(
    tmp_path: Path,
) -> None:
    assert status(custom({"family": "DSA"}, tmp_path), UNKNOWN_CIPHER) is (
        Status.UNKNOWN
    )


SET_ELSEWHERE = Unknown("set-elsewhere")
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
    "RSA-X931",
    "RSA-PKCS1V15-ENCRYPTION",
    "BROKEN-HASH",
    "BROKEN-CIPHER",
    "WITHDRAWN-RNG",
]

Expected = tuple[str, Any]
GO = "go"


def unknown_by_name(fact: Fact) -> dict[str, dict[str, Fact]]:
    """legacy's undecided rules when family and algorithm are unknown."""
    return {
        **{rule: {"family": fact} for rule in BY_NAME},
        "SMALL-BLOCK": {"family": fact, "algorithm": fact},
        "UNSIGNED-JWT": {"family": fact},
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
        OK,
        OK,
        QV,
    ),
    (
        9,
        {
            "primitive": "signature",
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
        OK,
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
        OK,
        OK,
        QV,
    ),
    (13, ("crypto/dsa", "Sign"), (VIOLATION, ["DSA"]), OK, QV),
    (14, ("crypto/ed25519", "Sign"), OK, ECC, QV),
    (
        15,
        ("crypto/ecdsa", "Sign"),
        OK,
        OK,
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
                "UNSIGNED-JWT": {"family": SET_ELSEWHERE},
            },
        ),
        ECC,
        QV,
    ),
    (
        21,
        ("crypto/cipher", "NewGCM"),
        ("unknown", unknown_by_name(Unknown("selected-by-argument", 1))),
        OK,
        (
            "unknown",
            {
                "QUANTUM-VULNERABLE": {
                    "quantum_safe": Unknown("selected-by-argument", 1)
                }
            },
        ),
    ),
    (
        22,
        ("crypto/aes", "NewCipher"),
        OK,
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
    (
        28,
        {"algorithm": "GOSTR3411-2012", "primitive": "hash", "operation": "hash"},
        OK,
        OK,
        OK,
    ),
    (
        29,
        {"algorithm": "GOSTR3410-2012", "primitive": "signature", "operation": "sign"},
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
        OK,
        OK,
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
        ("unknown", {"OLD-TLS": {"version": Unknown("selected-by-argument", 2)}}),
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
                **{
                    rule: facts
                    for rule, facts in unknown_by_name(UNCLASSIFIED).items()
                    if rule != "UNSIGNED-JWT"
                },
                "OLD-TLS": {"protocol": UNCLASSIFIED, "version": UNCLASSIFIED},
                "UNSIGNED-JWT": {"family": UNCLASSIFIED},
            },
        ),
        OK,
        ("unknown", {"QUANTUM-VULNERABLE": {"quantum_safe": UNCLASSIFIED}}),
    ),
    (
        39,
        {
            "algorithm": "HPKE",
            "curve": {"unknown": "set-elsewhere"},
            "operation": "encrypt",
        },
        OK,
        OK,
        QV,
    ),
    (
        40,
        {"algorithm": "RSA-X931", "operation": "sign"},
        (VIOLATION, ["RSA-X931"]),
        OK,
        QV,
    ),
    # A signature whose hash is broken (md5WithRSAEncryption).
    (
        41,
        {
            "algorithm": "RSASSA-PKCS1",
            "key_bits": 2048,
            "hash": "MD5",
            "operation": "sign",
        },
        (VIOLATION, ["BROKEN-HASH"]),
        OK,
        QV,
    ),
    (
        42,
        {"algorithm": "ECDSA", "curve": "P-384", "hash": "MD4", "operation": "verify"},
        (VIOLATION, ["BROKEN-HASH"]),
        OK,
        QV,
    ),
    # BROKEN-HASH covers a broken hash in a MAC or KDF too.
    (
        "42 (HMAC-MD5)",
        {"algorithm": "HMAC", "hash": "MD5", "operation": "authenticate"},
        (VIOLATION, ["BROKEN-HASH"]),
        OK,
        OK,
    ),
    # One of several hashes is no evidence.
    (
        43,
        {
            "algorithm": "RSASSA-PSS",
            "key_bits": 2048,
            "hash": {"unknown": "selected-by-argument", "argument": 1},
            "operation": "sign",
        },
        OK,
        OK,
        QV,
    ),
    # Only one of the possible hashes is SHA-1: no evidence of a SHA-1
    # signature.
    (
        "43 (several hashes)",
        {
            "algorithm": "RSASSA-PKCS1",
            "key_bits": 2048,
            "hash": ["SHA-1", "SHA-256"],
            "operation": "sign",
        },
        OK,
        OK,
        QV,
    ),
    # Keys: omitted only when the algorithm cannot apply, else unknown.
    (44, ("crypto/x509", "ParseECPrivateKey"), OK, OK, QV),
    (45, ("crypto/x509", "MarshalECPrivateKey"), OK, OK, QV),
    # A key that is parsed is known only at run time; a key that is
    # serialised is the argument's.
    *[
        (
            f"46 ({symbol})",
            (module, symbol),
            ("unknown", unknown_by_name(algorithm)),
            OK,
            ("unknown", {"QUANTUM-VULNERABLE": {"quantum_safe": algorithm}}),
        )
        for module, symbol, algorithm in [
            ("crypto/x509", "ParsePKCS8PrivateKey", RUNTIME),
            (
                "crypto/x509",
                "MarshalPKCS8PrivateKey",
                Unknown("selected-by-argument", 1),
            ),
            ("crypto/x509", "ParsePKIXPublicKey", RUNTIME),
            ("crypto/x509", "MarshalPKIXPublicKey", Unknown("selected-by-argument", 1)),
            ("crypto/tls", "X509KeyPair", RUNTIME),
            ("crypto/tls", "LoadX509KeyPair", RUNTIME),
        ]
    ],
    # PEM encryption is a use of its block cipher, not of the key inside.
    *[
        (
            f"47 ({symbol})",
            ("crypto/x509", symbol),
            ("unknown", unknown_by_name(cipher)),
            OK,
            ("unknown", {"QUANTUM-VULNERABLE": {"quantum_safe": cipher}}),
        )
        for symbol, cipher in [
            ("EncryptPEMBlock", Unknown("selected-by-argument", 5)),
            ("DecryptPEMBlock", RUNTIME),
        ]
    ],
    # Tink keysets: the algorithm is that of the keys in the keyset.
    *[
        (
            f"49 ({module}.{symbol})",
            (f"github.com/tink-crypto/tink-go/v2/{module}", symbol),
            ("unknown", unknown_by_name(SET_ELSEWHERE)),
            OK,
            ("unknown", {"QUANTUM-VULNERABLE": {"quantum_safe": SET_ELSEWHERE}}),
        )
        for module, symbol in [
            ("keyset", "NewBinaryReader"),
            ("keyset", "NewJSONReader"),
            ("keyset", "NewBinaryWriter"),
            ("keyset", "NewJSONWriter"),
            ("keyset", "NewManager"),
            ("keyset", "Read"),
            ("keyset", "ReadWithAssociatedData"),
            ("keyset", "ReadWithContext"),
            ("keyset", "Validate"),
            ("insecurecleartextkeyset", "Read"),
            ("insecurecleartextkeyset", "KeysetHandle"),
            ("keyset", "ReadWithNoSecrets"),
            ("keyset", "NewHandleWithNoSecrets"),
            ("jwt", "JWKSetToPublicKeysetHandle"),
        ]
    ],
    # A keyset made from a template, key, parameters or handle argument has
    # that argument's algorithm, unknown while the argument is not read.
    *[
        (
            f"49 ({module}.{symbol})",
            (f"github.com/tink-crypto/tink-go/v2/{module}", symbol),
            ("unknown", unknown_by_name(Unknown("selected-by-argument", 1))),
            OK,
            (
                "unknown",
                {
                    "QUANTUM-VULNERABLE": {
                        "quantum_safe": Unknown("selected-by-argument", 1)
                    }
                },
            ),
        )
        for module, symbol in [
            ("keyset", "NewHandle"),
            ("keyset", "NewManagerFromHandle"),
            ("insecurecleartextkeyset", "Write"),
            ("insecurecleartextkeyset", "KeysetMaterial"),
            ("jwt", "JWKSetFromPublicKeysetHandle"),
            ("core/registry", "NewKey"),
            ("core/registry", "NewKeyData"),
            ("keyderivation/prfbasedkeyderivation", "NewKey"),
        ]
    ],
    # Certificates, requests and revocation lists sign with, or hold, a key:
    # the signing key's argument when one is made, else known only at run
    # time.
    *[
        (
            f"50 ({symbol})",
            ("crypto/x509", symbol),
            ("unknown", unknown_by_name(algorithm)),
            OK,
            ("unknown", {"QUANTUM-VULNERABLE": {"quantum_safe": algorithm}}),
        )
        for symbol, algorithm in [
            ("CreateCertificate", Unknown("selected-by-argument", 5)),
            ("CreateCertificateRequest", Unknown("selected-by-argument", 3)),
            ("CreateRevocationList", Unknown("selected-by-argument", 4)),
            ("ParseCertificate", RUNTIME),
            ("ParseCertificates", RUNTIME),
            ("ParseCertificateRequest", RUNTIME),
            ("ParseCRL", RUNTIME),
        ]
    ],
    # An unknown algorithm whose library uses only symmetric ones for it is
    # quantum-safe; without that, its quantum safety is unknown.
    (
        48,
        {
            "primitive": "kdf",
            "algorithm": {"unknown": "set-elsewhere"},
            "basis": "symmetric",
        },
        ("unknown", unknown_by_name(SET_ELSEWHERE)),
        OK,
        OK,
    ),
    (
        49,
        {"primitive": "kdf", "algorithm": {"unknown": "set-elsewhere"}},
        ("unknown", unknown_by_name(SET_ELSEWHERE)),
        OK,
        ("unknown", {"QUANTUM-VULNERABLE": {"quantum_safe": SET_ELSEWHERE}}),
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


@pytest.mark.parametrize(
    ("symbol", "operation"),
    [("EncryptPEMBlock", "encrypt"), ("DecryptPEMBlock", "decrypt")],
)
def test_pem_encryption_is_a_use_of_a_block_cipher(symbol: str, operation: str) -> None:
    # Row 47: the cipher is not the algorithm of the key in the block.
    classification = go_finding("crypto/x509", symbol).classification
    assert classification is not None
    assert classification.asset_type == "algorithm"
    assert classification.primitive == "block-cipher"
    assert classification.operation == operation
    assert classification.related_material is None


def test_x25519_matches_its_registry_curve(tmp_path: Path) -> None:
    # Row 33: the curve X25519 fixes counts as a fact (Q2).
    policy = custom({"curve": "Curve25519"}, tmp_path)
    finding = make_finding({"algorithm": "X25519"})
    assert finding.columns.algorithm == "X25519"
    assert evaluate(policy, facts(finding, REGISTRY)).status is Status.VIOLATION


def test_unknown_rule_records_facts_in_condition_order(tmp_path: Path) -> None:
    when = {"operation": "encrypt", "family": "AES", "primitive": "block-cipher"}
    policy = custom(when, tmp_path)
    fact: dict[str, Fact] = {
        "operation": Unknown("set-elsewhere"),
        "family": "AES",
        "primitive": Unknown("runtime-value"),
    }
    (rule,) = evaluate(policy, fact).rules
    assert list(rule.unknown.items()) == [
        ("operation", Unknown("set-elsewhere")),
        ("primitive", Unknown("runtime-value")),
    ]


def test_any_records_the_facts_of_its_unknown_branches(tmp_path: Path) -> None:
    branches = [{"operation": "sign"}, {"family": "DES"}, {"primitive": "mac"}]
    policy = custom({"any": branches}, tmp_path)
    fact: dict[str, Fact] = {
        "operation": RUNTIME,
        "family": "AES",
        "primitive": SET_ELSEWHERE,
    }
    (rule,) = evaluate(policy, fact).rules
    assert dict(rule.unknown) == {"operation": RUNTIME, "primitive": SET_ELSEWHERE}


def test_flagged(tmp_path: Path) -> None:
    fact: dict[str, Fact] = {"family": "DES", "operation": RUNTIME}
    violation = custom({"family": "DES"}, tmp_path)
    assert evaluate(violation, fact).flagged
    undecided = {"operation": "encrypt"}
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

    def counting(
        policy: Policy,
        fact: Mapping[str, Fact],
        type_reference: bool = False,
        candidates: Sequence[Mapping[str, Fact]] | None = None,
    ) -> PolicyResult:
        calls.append(policy.name)
        return original(policy, fact, type_reference, candidates)

    monkeypatch.setattr(policy_module, "evaluate", counting)
    checker = Checker([shipped()["legacy"]], REGISTRY)
    first = make_finding({"algorithm": "MD5"}, line=1)
    second = make_finding({"algorithm": "MD5"}, line=7)
    assert checker.results(first) == checker.results(second)
    assert calls == ["legacy"]
    checker.results(make_finding({"algorithm": "MD4"}, line=1))
    assert calls == ["legacy", "legacy"]


def test_checker_finds_candidates_only_for_flag_unknown(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    calls: list[Finding] = []
    original = policy_module.candidates

    def counting(
        finding: Finding, registry: Registry
    ) -> tuple[dict[str, Fact], ...] | None:
        calls.append(finding)
        return original(finding, registry)

    monkeypatch.setattr(policy_module, "candidates", counting)
    finding = make_finding(UNKNOWN_CIPHER)
    Checker(list(shipped().values()), REGISTRY).results(finding)
    assert calls == []
    Checker([custom({"family": "DES"}, tmp_path, flag_unknown=True)], REGISTRY).results(
        finding
    )
    assert calls == [finding]


def test_checker_keeps() -> None:
    checker = Checker([shipped()["legacy"]], REGISTRY)
    md5 = go_finding("crypto/md5", "Sum")
    gcm = go_finding("crypto/cipher", "NewGCM")
    sha1 = go_finding("crypto/sha1", "Sum")
    violation, unknown = {Status.VIOLATION}, {Status.UNKNOWN}
    assert checker.keeps(md5, violation) and not checker.keeps(md5, unknown)
    assert checker.keeps(gcm, unknown) and not checker.keeps(gcm, violation)
    assert checker.keeps(md5, violation | unknown)
    assert checker.keeps(gcm, violation | unknown)
    assert not checker.keeps(sha1, violation | unknown)


def test_checker_flagged(tmp_path: Path) -> None:
    lenient = Checker([shipped()["legacy"]], REGISTRY)
    strict = Checker([custom({"family": "AES"}, tmp_path, flag_unknown=True)], REGISTRY)
    aes = go_finding("crypto/aes", "NewCipher")
    assert lenient.flagged(go_finding("crypto/md5", "Sum"))
    assert not lenient.flagged(aes)
    assert strict.flagged(make_finding(None))


def test_policy_result_json() -> None:
    legacy, ecc, quantum = shipped().values()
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
    gcm = evaluate(legacy, facts(go_finding("crypto/cipher", "NewGCM"), REGISTRY))
    assert gcm.to_dict()["status"] == "unknown"
    assert gcm.to_dict()["rules"][0] == {
        "id": "TDEA",
        "unknown": {"family": {"unknown": "selected-by-argument", "argument": 1}},
    }
    either = make_finding({"algorithm": ["DES", "AES"]})
    assert {"id": "BROKEN-CIPHER", "unknown": {"family": ["AES", "DES"]}} in (
        evaluate(legacy, facts(either, REGISTRY)).to_dict()["rules"]
    )
    unclassified = evaluate(quantum, facts(make_finding(None), REGISTRY))
    assert unclassified.to_dict() == {
        "policy": "quantum-vulnerable",
        "status": "unknown",
        "rules": [
            {
                "id": "QUANTUM-VULNERABLE",
                "unknown": {"quantum_safe": {"unknown": "unclassified"}},
            }
        ],
    }
    ok = evaluate(ecc, facts(go_finding("crypto/md5", "Sum"), REGISTRY))
    assert ok.to_dict() == {"policy": "ecc-128", "status": "ok"}


def test_a_type_reference_is_never_undecided(tmp_path: Path) -> None:
    policy = custom({"family": "AES"}, tmp_path)
    unknown_family = {"family": Unknown("runtime-value"), "operation": None}
    assert evaluate(policy, unknown_family).status is Status.UNKNOWN
    assert evaluate(policy, unknown_family, type_reference=True).status is Status.OK
    # What is known about a named type can still violate a rule.
    aes = {"family": "AES", "operation": None}
    assert evaluate(policy, aes, type_reference=True).status is Status.VIOLATION
    # A type whose classification has an operation is a use.
    encrypt = {"family": Unknown("runtime-value"), "operation": "encrypt"}
    assert evaluate(policy, encrypt, type_reference=True).status is Status.UNKNOWN


@pytest.mark.parametrize(
    ("when", "data", "expected"),
    [
        # Every public-key encryption algorithm is quantum-vulnerable, so
        # crypto.Decrypter is known to be.
        (
            {"quantum_safe": False},
            {"primitive": "public-key-encryption", "algorithm": RUNTIME.to_dict()},
            Status.VIOLATION,
        ),
        # Some block ciphers are AES and some are not.
        (
            {"family": "AES"},
            {"primitive": "block-cipher", "algorithm": RUNTIME.to_dict()},
            Status.OK,
        ),
    ],
)
def test_a_type_reference_follows_a_rule_combined_over_the_candidates(
    when: dict[str, Any], data: dict[str, Any], expected: Status, tmp_path: Path
) -> None:
    policy = custom(when, tmp_path, flag_unknown=True)
    named = dataclasses.replace(make_finding(data), type_reference=True)
    (result,) = Checker([policy], REGISTRY).results(named)
    assert result.status is expected


def test_the_checker_reads_type_references() -> None:
    checker = Checker([shipped()["legacy"]], REGISTRY)
    block = {"primitive": "block-cipher", "algorithm": {"unknown": "runtime-value"}}
    named = dataclasses.replace(make_finding(block), type_reference=True)
    assert [r.status for r in checker.results(make_finding(block))] == [Status.UNKNOWN]
    assert [r.status for r in checker.results(named)] == [Status.OK]


def test_unsigned_jwt_is_legacy() -> None:
    found = make_finding({"algorithm": "none", "operation": "verify"})
    fact = facts(found, REGISTRY)
    legacy = evaluate(shipped()["legacy"], fact)
    assert outcome(legacy) == (VIOLATION, ["UNSIGNED-JWT"])
    (result,) = legacy.rules
    assert result.rule.message == (
        "JSON Web Tokens with algorithm 'none' have no signature, "
        "so anyone can forge them."
    )


@pytest.mark.parametrize(
    ("limit", "flag", "expected"),
    [
        (512, True, Status.VIOLATION),
        (512, False, Status.VIOLATION),
        (256, True, Status.UNKNOWN),
        (256, False, Status.OK),
        (128, True, Status.OK),
        (128, False, Status.OK),
    ],
)
def test_key_choice_policy(
    tmp_path: Path, limit: int, flag: bool, expected: Status
) -> None:
    from cryptogrep.report import policy_report

    catalog = Catalog()
    header = {"library": "lib", "version": 3}
    catalog.add_symbols(
        header | {"modules": {"m": {"version": "1", "symbols": ["Encrypt"]}}},
        "'lib.json'",
    )
    entry = {
        "algorithm": ["AES-128", "AES-256"],
        "primitive": "block-cipher",
        "operation": "encrypt",
    }
    catalog.add_classification(
        header | {"modules": {"m": {"symbols": {"Encrypt": entry}}}}, "'f.json'"
    )
    (hit,) = catalog.lookup(Symbol("Encrypt", frozenset({"m"})))
    assert hit.classification is not None
    finding = dataclasses.replace(
        make_finding(entry, "lib", "m", "Encrypt"), classification=hit.classification
    )
    policy = custom({"key_bits": {"lt": limit}}, tmp_path, flag_unknown=flag)
    checker = Checker([policy], REGISTRY)
    (result,) = checker.results(finding)
    assert result.to_dict()["status"] == expected.value
    for status in (Status.VIOLATION, Status.UNKNOWN):
        report = policy_report([finding], checker.results, {status})
        assert report.count("a.go#L1") == int(status == expected)
    data = finding.to_dict(REGISTRY)["classification"]
    assert data["algorithm"] == entry["algorithm"]
    assert data["key_bits"] == RUNTIME.to_dict()


def test_key_policy_uses_curve_size_independently_of_strength(tmp_path: Path) -> None:
    key = custom({"key_bits": {"lt": 256}}, tmp_path, flag_unknown=True)
    strength = custom({"security_bits": {"lt": 256}}, tmp_path, flag_unknown=True)
    assert status(key, {"algorithm": "AES"}) == Status.UNKNOWN
    ec = {"algorithm": "EC", "curve": "P-256"}
    assert (
        status(custom({"key_bits": {"lt": 512}}, tmp_path, flag_unknown=True), ec)
        == Status.VIOLATION
    )
    assert status(key, ec) == Status.OK
    assert status(strength, ec) == Status.VIOLATION


@pytest.mark.parametrize(
    ("names", "size"),
    [
        (["Ed25519", "ML-DSA-44"], 256),
        (["AES-128", "SHA-256"], 128),
        (["X25519", "SecP256r1MLKEM768"], 256),
    ],
)
def test_inapplicable_alternative_does_not_establish_a_key_length(
    names: list[str], size: int, tmp_path: Path
) -> None:
    data = {"algorithm": names}
    finding = make_finding(data)
    assert facts(finding, REGISTRY)["key_bits"] == frozenset({None, size})
    assert finding.to_dict(REGISTRY)["classification"]["key_bits"] == RUNTIME.to_dict()
    for flag, expected in [(False, Status.OK), (True, Status.UNKNOWN)]:
        policy = custom({"key_bits": {"lt": 512}}, tmp_path, flag_unknown=flag)
        assert status(policy, data) == expected
        policy = custom({"key_bits": {"lt": 128}}, tmp_path, flag_unknown=flag)
        assert status(policy, data) == Status.OK


def test_reference_label_alone_never_exempts_unknown_key_size(tmp_path: Path) -> None:
    from cryptogrep.model import Syntax

    policy = custom({"key_bits": {"lt": 256}}, tmp_path, flag_unknown=True)
    checker = Checker([policy], REGISTRY)
    aes = make_finding({"primitive": "block-cipher", "algorithm": "AES"})
    function = dataclasses.replace(aes, syntax=Syntax.REFERENCE)
    named = dataclasses.replace(function, type_reference=True)
    assert function.report_operation == named.report_operation == "reference"
    assert facts(function, REGISTRY)["operation"] is None
    assert [checker.results(f)[0].status for f in (named, function, named)] == [
        Status.OK,
        Status.UNKNOWN,
        Status.OK,
    ]
