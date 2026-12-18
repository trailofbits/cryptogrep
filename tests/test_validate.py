import json
from pathlib import Path
from typing import Any

import pytest

from cryptogrep import vocabulary
from cryptogrep.registry import DATA
from cryptogrep.validate import ValidationError, validate

SOURCE = "'f.json'"
POLICIES = Path(__file__).parents[1] / "policies"


def message(schema: str, data: object) -> str:
    with pytest.raises(ValidationError) as error:
        validate(schema, data, SOURCE)
    return str(error.value)


def classification(**default: object) -> dict[str, Any]:
    return {"library": "x", "version": 3, "modules": {"m": {"default": default}}}


def test_valid_documents_pass() -> None:
    validate(
        "catalog",
        {
            "library": "x",
            "version": 3,
            "modules": {"m": {"version": "1.0", "symbols": ["New"]}},
        },
        SOURCE,
    )
    block = {"module": "crypto/cipher", "name": "Block"}
    validate(
        "catalog",
        {
            "library": "x",
            "version": 3,
            "modules": {
                "m": {
                    "version": "1.0",
                    "symbols": ["New", "Key"],
                    "types": {"Key": [block]},
                    "returns": {"New": [block, None]},
                    "fields": {"Key.Block": block},
                }
            },
        },
        SOURCE,
    )
    validate(
        "classification",
        classification(algorithm="AES", key_bits={"unknown": "runtime-value"}),
        SOURCE,
    )


def test_catalog_modules_record_a_version_and_optionally_a_commit() -> None:
    def catalog(**module: object) -> dict[str, Any]:
        return {"library": "x", "version": 3, "modules": {"m": module}}

    validate("catalog", catalog(version="v1.0", commit="abc", symbols=["N"]), SOURCE)
    assert message("catalog", catalog(symbols=["N"])) == (
        "'f.json': modules.m: missing 'version'"
    )
    assert message("catalog", catalog(version="", symbols=["N"])) == (
        "'f.json': modules.m.version: must be a non-empty string"
    )
    assert message("catalog", catalog(version="1", commit=7, symbols=["N"])) == (
        "'f.json': modules.m.commit: must be a non-empty string"
    )
    not_an_object = {"library": "x", "version": 3, "modules": {"m": ["N"]}}
    assert message("catalog", not_an_object) == (
        "'f.json': modules.m: must be an object with 'version' and 'symbols'"
    )


def test_classification_modules_may_record_the_version_they_classify() -> None:
    def data(**module: object) -> dict[str, Any]:
        return {"library": "x", "version": 3, "modules": {"m": module}}

    validate("classification", data(version="v1.0", default={}), SOURCE)
    assert message("classification", data(version=1, default={})) == (
        "'f.json': modules.m.version: must be a non-empty string"
    )
    assert message("classification", data(version="v1.0")) == (
        "'f.json': modules.m: must have 'default', 'prefixes' or 'symbols'"
    )


def test_not_an_object() -> None:
    assert message("catalog", []) == "'f.json': must be a JSON object"


def test_missing_key() -> None:
    assert (
        message("catalog", {"version": 3, "modules": {}})
        == "'f.json': missing 'library'"
    )


def test_unknown_key() -> None:
    data = {"library": "x", "version": 3, "modules": {"m": {"symbol": {}}}}
    assert (
        message("classification", data) == "'f.json': modules.m: unknown key 'symbol'"
    )


def test_enum() -> None:
    assert message("classification", classification(asset_type="key")) == (
        "'f.json': modules.m.default.asset_type: must be one of: "
        + ", ".join(vocabulary.ASSET_TYPES)
    )


def test_any_of_uses_its_x_error() -> None:
    assert message("classification", classification(mode="xyz")) == (
        "'f.json': modules.m.default.mode: must be one of: "
        + ", ".join(vocabulary.MODES)
        + ", or an unknown"
    )


def test_pkcs5_padding_is_rejected() -> None:
    # PKCS #5 padding is PKCS #7 padding on 8-byte blocks: catalogs write pkcs7.
    assert "pkcs5" not in vocabulary.PADDINGS
    assert message("classification", classification(padding="pkcs5")) == (
        "'f.json': modules.m.default.padding: must be one of: "
        + ", ".join(vocabulary.PADDINGS)
        + ", or an unknown"
    )


@pytest.mark.parametrize(
    "unknown",
    [
        {"unknown": "selected-by-argument"},
        {"unknown": "runtime-value", "argument": 2},
        # Only cryptogrep gives these reasons.
        {"unknown": "not-stated"},
        {"unknown": "unclassified"},
    ],
)
def test_malformed_unknowns(unknown: dict[str, Any]) -> None:
    assert message("classification", classification(algorithm=unknown)) == (
        "'f.json': modules.m.default.algorithm: must be a registry algorithm, "
        "a list of two or more, or an unknown"
    )


def test_wrong_version() -> None:
    data = {"library": "x", "version": 2, "modules": {"m": {"default": {}}}}
    assert message("classification", data) == "'f.json': version: must be 3"


FAILING = {"type", "const", "pattern", "minItems", "minProperties", "minLength",
           "minimum", "uniqueItems", "anyOf", "if", "not"}  # fmt: skip


@pytest.mark.parametrize("name", ["catalog", "classification", "policy"])
def test_every_failing_node_has_an_x_error(name: str) -> None:
    """
    Every node that can fail with a keyword other than required,
    additionalProperties or enum has an x-error on itself or an ancestor.
    A definition counts as covered when every reference to it is.
    """
    schema = json.loads((DATA / f"{name}.schema.json").read_bytes())
    uncovered: list[str] = []
    references: dict[str, list[bool]] = {}

    # validate() reports an error inside anyOf, if or not as that node, so
    # below one the nearest x-error is the node's; elsewhere each property
    # needs its own.
    def walk(node: object, covered: bool, inside: bool, path: str) -> None:
        if isinstance(node, list):
            for i, item in enumerate(node):
                walk(item, covered, inside, f"{path}/{i}")
        elif isinstance(node, dict):
            covered = covered or "x-error" in node
            if "$ref" in node:
                references.setdefault(node["$ref"], []).append(covered)
            if FAILING & node.keys() and not covered:
                uncovered.append(path)
            for key, value in node.items():
                if key in ("$defs", "enum", "required", "x-error", "description"):
                    continue
                child_inside = inside or key in ("anyOf", "if", "then", "else", "not")
                child_covered = covered and (child_inside or key != "properties")
                walk(value, child_covered, child_inside, f"{path}/{key}")

    walk({k: v for k, v in schema.items() if k != "$defs"}, False, False, "#")
    for definition, node in schema.get("$defs", {}).items():
        walk(node, False, False, f"#/$defs/{definition}")
    missing = [
        path
        for path in uncovered
        if not all(references.get("/".join(path.split("/")[:3]), [False]))
    ]
    assert missing == []


def test_classification_enums_match_vocabulary() -> None:
    defs = json.loads((DATA / "classification.schema.json").read_bytes())["$defs"]
    assert defs["asset_type"]["enum"] == list(vocabulary.ASSET_TYPES)
    assert defs["primitive"]["enum"] == list(vocabulary.PRIMITIVES)
    assert defs["operation"]["enum"] == list(vocabulary.OPERATIONS)
    assert defs["mode"]["enum"] == list(vocabulary.MODES)
    assert defs["padding"]["enum"] == list(vocabulary.PADDINGS)
    assert defs["protocol"]["enum"] == list(vocabulary.PROTOCOLS)
    assert defs["related_material"]["enum"] == list(vocabulary.RELATED_MATERIALS)
    assert defs["material_format"]["enum"] == list(vocabulary.MATERIAL_FORMATS)
    assert defs["unknown"]["properties"]["unknown"]["enum"] == list(
        vocabulary.UNKNOWN_REASONS
    )


@pytest.mark.parametrize("path", sorted(POLICIES.glob("*.json")), ids=lambda p: p.name)
def test_policy_schema_accepts_the_shipped_policies(path: Path) -> None:
    validate("policy", json.loads(path.read_bytes()), SOURCE)


def policy(**changes: object) -> dict[str, Any]:
    rule = {"id": "R", "message": "M.", "when": {"family": "DES"}}
    return {"name": "p", "description": "D", "rules": [rule]} | changes


def rule(**changes: object) -> dict[str, Any]:
    return policy(
        rules=[{"id": "R", "message": "M.", "when": {"family": "DES"}} | changes]
    )


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        ([], "must be a JSON object"),
        (policy(**{"$schema": 1}), "$schema: must be a string"),
        (policy(name="Legacy"), "name: must be lowercase letters, digits and hyphens"),
        (policy(description=""), "description: must be a non-empty string"),
        (policy(source=""), "source: must be a non-empty string"),
        (policy(flag_unknown="yes"), "flag_unknown: must be true or false"),
        (policy(rules=[]), "rules: must be a non-empty list of rules"),
        (
            policy(rules=[1]),
            "rules.0: must be an object with 'id', 'message' and 'when'",
        ),
        (rule(id="r"), "rules.0.id: must be uppercase letters, digits and hyphens"),
        (rule(message=""), "rules.0.message: must be a non-empty string"),
        (rule(source=""), "rules.0.source: must be a non-empty string"),
        (rule(flag_unknown=1), "rules.0.flag_unknown: must be true or false"),
        (rule(when={}), "rules.0.when: must be an object of conditions"),
        (
            rule(when={"family": 1}),
            'rules.0.when.family: must be a value, a list of values, or {"not": …}',
        ),
        (
            rule(when={"family": {"not": []}}),
            'rules.0.when.family: must be a value, a list of values, or {"not": …}',
        ),
        (
            rule(when={"key_bits": "x"}),
            "rules.0.when.key_bits: must be a number, a list of numbers, "
            "or an object of lt, le, gt, ge and not",
        ),
        (
            rule(when={"quantum_safe": 0}),
            "rules.0.when.quantum_safe: must be true or false",
        ),
        (
            rule(when={"any": [{"family": "DES"}]}),
            "rules.0.when.any: must be a list of two or more condition objects",
        ),
        (rule(when={"colour": "red"}), "rules.0.when: unknown key 'colour'"),
        (
            policy(rules=[{"id": "R", "when": {"family": "DES"}}]),
            "rules.0: missing 'message'",
        ),
    ],
)
def test_policy_schema_messages(data: object, expected: str) -> None:
    assert message("policy", data) == f"{SOURCE}: {expected}"


def test_a_symbol_may_have_a_list_of_two_or_more_classifications() -> None:
    def symbols(value: object, kind: str = "symbols") -> dict[str, Any]:
        return {"library": "x", "version": 3, "modules": {"m": {kind: {"S": value}}}}

    rsa, rc4 = {"algorithm": "RSA"}, {"algorithm": "RC4"}
    validate("classification", symbols([rsa, rc4]), SOURCE)
    for short in ([], [rsa]):
        assert message("classification", symbols(short)) == (
            "'f.json': modules.m.symbols.S: "
            "must be an object of facts or a list of two or more"
        )
    assert message("classification", symbols([rsa, {"x": 1}])) == (
        "'f.json': modules.m.symbols.S.1: unknown key 'x'"
    )
    # Prefixes and defaults name one classification.
    assert message("classification", symbols([rsa, rc4], "prefixes")) == (
        "'f.json': modules.m.prefixes.S: must be an object of facts"
    )


def with_arguments(arguments: object, **tables: object) -> dict[str, Any]:
    rule = {
        "algorithm": {"unknown": "selected-by-argument", "argument": 1},
        "arguments": arguments,
    }
    data: dict[str, Any] = {
        "library": "x",
        "version": 3,
        "modules": {"m": {"symbols": {"S": rule}}},
    }
    if tables:
        data["tables"] = tables
    return data


VALID_RULES: list[object] = [
    {"table": "t"},
    {"strings": {"aes": {"algorithm": "AES"}}},
    {"strings": {"aes": [{"algorithm": "AES"}, {"algorithm": "RSA"}]}},
    {"strings": {"aes": [{"algorithm": "AES"}]}},
    {"case": "insensitive", "strings": {"aes": {}}},
    {"split": {"separator": ":", "join": "list"}, "strings": {"aes": {}}},
    {"split": {"separator": "/", "join": "merge"}, "strings": {"aes": {}}},
    {
        "split": {"separator": "/", "join": "merge", "parts": [1, 3]},
        "strings": {"aes": {}},
    },
    {
        "split": {"separator": "/", "join": "merge"},
        "whole": {"aes": {"mode": "ecb"}},
        "strings": {"aes": {}},
    },
    {"integers": {"1024": {"algorithm": "AES"}, "-1": {}}},
    {"integer": "key_bits"},
    {"integer": {"fact": "key_bits", "unit": "bytes"}},
    {"integer": {"fact": "key_bits", "unit": "bits"}},
    {"constants": {"AES_ENCRYPT": {"operation": "encrypt"}}},
]


@pytest.mark.parametrize("rule", VALID_RULES)
def test_argument_rules(rule: object) -> None:
    validate(
        "classification",
        with_arguments({"1": rule}, t={"strings": {"aes": {"algorithm": "AES"}}}),
        SOURCE,
    )


ARGUMENTS = "'f.json': modules.m.symbols.S.arguments"
RULE_ERROR = (
    "must be {\"table\": \"<name>\"} or an object with 'strings', 'whole', "
    "'integers', 'constants', 'algorithms', 'integer', 'case', 'split', 'properties', "
    "'items' or 'flags'"
)


@pytest.mark.parametrize(
    ("arguments", "expected"),
    [
        ([], f"{ARGUMENTS}: must be an object of argument rules by position (1, 2, …)"),
        ({}, f"{ARGUMENTS}: must be an object of argument rules by position (1, 2, …)"),
        (
            {"0": {"integer": "key_bits"}},
            f"{ARGUMENTS}: must be an object of argument rules by position (1, 2, …)",
        ),
        (
            {"1": {"if_null": "unknown"}},
            f'{ARGUMENTS}.1: must be {{"if_null": "library"}}',
        ),
        (
            {"1": {"if_null": "library", "table": "t"}},
            f'{ARGUMENTS}.1: must be {{"if_null": "library"}}',
        ),
        ({"1": {}}, f"{ARGUMENTS}.1: {RULE_ERROR}"),
        ({"1": {"case": "insensitive"}}, f"{ARGUMENTS}.1: {RULE_ERROR}"),
        ({"1": {"table": "t", "integer": "key_bits"}}, f"{ARGUMENTS}.1: {RULE_ERROR}"),
        ({"1": {"colour": {}}}, f"{ARGUMENTS}.1: unknown key 'colour'"),
        (
            {"1": {"case": "sensitive", "strings": {"a": {}}}},
            f'{ARGUMENTS}.1.case: must be "insensitive"',
        ),
        (
            {"1": {"split": {"separator": ":"}, "strings": {"a": {}}}},
            f"{ARGUMENTS}.1.split: must be "
            '{"separator": "<text>", "join": "list"} or '
            '{"separator": "<text>", "join": "merge"}',
        ),
        (
            {
                "1": {
                    "split": {"separator": ":", "join": "list", "parts": []},
                    "strings": {"a": {}},
                }
            },
            f"{ARGUMENTS}.1.split: must be "
            '{"separator": "<text>", "join": "list"} or '
            '{"separator": "<text>", "join": "merge"}',
        ),
        (
            {
                "1": {
                    "split": {"separator": ":", "join": "list", "parts": [0]},
                    "strings": {"a": {}},
                }
            },
            f"{ARGUMENTS}.1.split: must be "
            '{"separator": "<text>", "join": "list"} or '
            '{"separator": "<text>", "join": "merge"}',
        ),
        (
            {
                "1": {
                    "split": {"separator": ":", "join": "list", "parts": [1, 1]},
                    "strings": {"a": {}},
                }
            },
            f"{ARGUMENTS}.1.split: must be "
            '{"separator": "<text>", "join": "list"} or '
            '{"separator": "<text>", "join": "merge"}',
        ),
        (
            {
                "1": {
                    "split": {"separator": ":", "join": "list", "parts": ["1"]},
                    "strings": {"a": {}},
                }
            },
            f"{ARGUMENTS}.1.split: must be "
            '{"separator": "<text>", "join": "list"} or '
            '{"separator": "<text>", "join": "merge"}',
        ),
        (
            {"1": {"integer": "curve"}},
            f'{ARGUMENTS}.1.integer: must be "key_bits" or '
            '{"fact": "key_bits", "unit": "bits"} or '
            '{"fact": "key_bits", "unit": "bytes"}',
        ),
        (
            {"1": {"strings": {}}},
            f"{ARGUMENTS}.1.strings: must be a non-empty object of facts or lists "
            "of classifications",
        ),
        (
            {"1": {"strings": {"a": []}}},
            f"{ARGUMENTS}.1.strings.a: must be a non-empty object of facts or lists "
            "of classifications",
        ),
        (
            {"1": {"whole": {}, "strings": {"a": {}}}},
            f"{ARGUMENTS}.1.whole: must be a non-empty object of names and the "
            "facts they select",
        ),
        (
            {"1": {"whole": {"a": []}, "strings": {"a": {}}}},
            f"{ARGUMENTS}.1.whole.a: must be a non-empty object of names and the "
            "facts they select",
        ),
        (
            {"1": {"integers": {"ten": {}}}},
            f"{ARGUMENTS}.1.integers: must be a decimal integer",
        ),
        (
            {"1": {"strings": {"a": {"algorithm": 1}}}},
            f"{ARGUMENTS}.1.strings.a.algorithm: must be a registry algorithm, "
            "a list of two or more, or an unknown",
        ),
    ],
)
def test_argument_rule_messages(arguments: object, expected: str) -> None:
    assert message("classification", with_arguments(arguments)) == expected


def test_tables_messages() -> None:
    data = with_arguments({"1": {"table": "t"}})
    data["tables"] = {}
    assert message("classification", data) == (
        "'f.json': tables: must be a non-empty object of value tables"
    )
    data["tables"] = {"t": {"case": "insensitive"}}
    assert message("classification", data) == f"'f.json': tables.t: {RULE_ERROR}"
