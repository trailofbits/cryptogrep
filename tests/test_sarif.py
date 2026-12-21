from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

import pytest
from sarif import errors, github_errors, validate_sarif
from source_paths import ANCHOR, SRC, SRC_URI

from cryptogrep import sarif
from cryptogrep.classification import Classification, Unknown, columns
from cryptogrep.model import Evidence, Finding, LocalOrigin, Location, SourceFile
from cryptogrep.policy import (
    Checker,
    Conditions,
    Flag,
    Number,
    Policy,
    Rule,
    Status,
    Text,
    load_policies,
)
from cryptogrep.registry import default_registry
from cryptogrep.remote import GitOrigin, Host
from cryptogrep.scanner import create_scanner

MINIMAL: dict[str, Any] = {
    "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json",
    "version": "2.1.0",
    "runs": [
        {
            "tool": {
                "driver": {
                    "name": "tool",
                    "rules": [
                        {
                            "id": "r",
                            "shortDescription": {"text": "Short."},
                            "fullDescription": {"text": "Full."},
                            "help": {"text": "Help."},
                        }
                    ],
                }
            },
            "invocations": [
                {
                    "executionSuccessful": True,
                    "workingDirectory": {"uri": "file:///src/"},
                }
            ],
            "results": [
                {
                    "ruleId": "r",
                    "ruleIndex": 0,
                    "message": {"text": "Found."},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "file:///src/a.go"},
                                "region": {"startLine": 3},
                            }
                        }
                    ],
                }
            ],
        }
    ],
}


def test_a_minimal_log_is_valid() -> None:
    validate_sarif(MINIMAL)


def test_a_schema_error_is_found() -> None:
    log = copy.deepcopy(MINIMAL)
    log["version"] = "2.0.0"
    assert errors(log) == ["$.version: '2.0.0' is not one of ['2.1.0']"]


def test_an_https_artifact_uri_is_an_error() -> None:
    log = copy.deepcopy(MINIMAL)
    location = log["runs"][0]["results"][0]["locations"][0]
    location["physicalLocation"]["artifactLocation"]["uri"] = (
        "https://github.com/o/r/blob/main/a.go"
    )
    assert not errors(log)
    assert github_errors(log) == [
        "$.runs[0].results[0].locations[0]: "
        "'https://github.com/o/r/blob/main/a.go' is neither a file URI nor "
        "relative to a base"
    ]


def test_a_missing_help_text_is_an_error() -> None:
    log = copy.deepcopy(MINIMAL)
    del log["runs"][0]["tool"]["driver"]["rules"][0]["help"]
    assert not errors(log)
    assert github_errors(log) == ["$.runs[0].tool.driver.rules[0].help: no text"]


@pytest.mark.parametrize(
    ("uri", "base", "error"),
    [
        ("a.go", "REPO1", None),
        ("/a.go", "REPO1", "'/a.go' with a base is not a relative path"),
        ("a.go", "REPO2", "base 'REPO2' is not defined"),
        (
            "file:///elsewhere/a.go",
            None,
            "'file:///elsewhere/a.go' is not under a working directory",
        ),
    ],
)
def test_artifact_uris(uri: str, base: str | None, error: str | None) -> None:
    log = copy.deepcopy(MINIMAL)
    run = log["runs"][0]
    run["originalUriBaseIds"] = {"REPO1": {"uri": "https://github.com/o/r/blob/c/"}}
    artifact: dict[str, Any] = {"uri": uri}
    if base is not None:
        artifact["uriBaseId"] = base
    run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"] = artifact
    assert not errors(log)
    expected = [] if error is None else [f"$.runs[0].results[0].locations[0]: {error}"]
    assert github_errors(log) == expected


@pytest.mark.parametrize(
    "base", ["a/", "https://h/a", "https://h/a/?q/", "https://h/../a/"]
)
def test_bad_bases(base: str) -> None:
    log = copy.deepcopy(MINIMAL)
    log["runs"][0]["originalUriBaseIds"] = {"REPO1": {"uri": base}}
    assert github_errors(log) == [
        f"$.runs[0].originalUriBaseIds.REPO1: bad base '{base}'"
    ]


def test_rule_index_must_match_rule_id() -> None:
    log = copy.deepcopy(MINIMAL)
    log["runs"][0]["results"][0]["ruleId"] = "other"
    assert github_errors(log) == [
        "$.runs[0].results[0]: ruleIndex does not match ruleId"
    ]


REGISTRY = default_registry()
RUNTIME = Unknown("runtime-value")


def rule(
    id: str,
    message: str,
    when: Conditions,
    flag_unknown: bool = False,
    source: str | None = None,
) -> Rule:
    return Rule(id, message, when, flag_unknown, source)


def family(name: str) -> Conditions:
    return Conditions((("family", Text(frozenset({name}))),))


P = Policy(
    "p",
    "Policy p",
    (
        rule("DES", "No DES.", family("DES"), source="Rule source"),
        rule(
            "WEAK",
            "Too weak.",
            Conditions((("security_bits", Number(lt=112)),)),
        ),
        rule("MD5", "No MD5.", family("MD5")),
    ),
    source="Policy source",
)
Q = Policy("q", "Policy q", (rule("AES", "No AES.", family("AES"), flag_unknown=True),))
DES = Classification(
    asset_type="algorithm",
    primitive="block-cipher",
    algorithm="DES",
    operation="encrypt",
)
AEAD = Classification(asset_type="algorithm", primitive="aead", algorithm=RUNTIME)
AES_GCM = Classification(
    asset_type="algorithm",
    primitive="aead",
    algorithm="AES-GCM",
    key_bits=256,
    operation="encrypt",
)


def finding(
    classification: Classification | None,
    text: str = "des.NewCipher",
    file: SourceFile | None = None,
    evidence: tuple[Evidence, ...] = (),
) -> Finding:
    file = file or SourceFile(SRC / "a.go", LocalOrigin())
    return Finding(
        location=Location(file, 3, 2, 3, 15),
        root=SRC,
        text=text,
        library="Go",
        module="crypto/des",
        symbol="NewCipher",
        classification=classification,
        columns=columns(classification, REGISTRY),
        evidence=evidence,
    )


ALL = frozenset(Status)


def results(
    f: Finding, policies: tuple[Policy, ...] = (P, Q), shown: frozenset[Status] = ALL
) -> list[tuple[str, str, str]]:
    checker = Checker(policies, REGISTRY) if policies else None
    return [(r.rule_id, r.level, r.message) for r in sarif.results(f, checker, shown)]


def test_policy_rules() -> None:
    found = sarif.rules((P, Q))
    assert [r["id"] for r in found] == [
        "p/DES",
        "p/WEAK",
        "p/MD5",
        "p/unknown",
        "q/AES",
        "q/unknown",
    ]
    assert found[0] == {
        "id": "p/DES",
        "shortDescription": {"text": "No DES."},
        "fullDescription": {"text": "No DES."},
        "help": {
            "text": "No DES.\n\nPolicy 'p': Policy p\n"
            "Source: Rule source; Policy source"
        },
        "defaultConfiguration": {"level": "error"},
        "properties": {"tags": ["cryptography", "p"]},
    }
    assert (
        found[1]["help"]["text"]
        == "Too weak.\n\nPolicy 'p': Policy p\nSource: Policy source"
    )
    assert found[3] == {
        "id": "p/unknown",
        "shortDescription": {"text": "A use whose status under policy 'p' is unknown."},
        "fullDescription": {
            "text": "cryptogrep cannot tell whether the use violates a rule of "
            "policy 'p' (Policy p), because a fact that the rule names is not known."
        },
        "help": {
            "text": "cryptogrep cannot tell whether the use violates a rule of "
            "policy 'p' (Policy p), because a fact that the rule names is not known."
        },
        "defaultConfiguration": {"level": "note"},
        "properties": {"tags": ["cryptography", "p"]},
    }
    assert found[4]["help"]["text"] == "No AES.\n\nPolicy 'q': Policy q"


def test_the_inventory_rule() -> None:
    assert sarif.rules(()) == [
        {
            "id": "crypto-use",
            "shortDescription": {"text": "A use of a cryptographic library."},
            "fullDescription": {
                "text": "A call, type, constant or other name of a cryptographic "
                "library that cryptogrep found."
            },
            "help": {
                "text": "A call, type, constant or other name of a cryptographic "
                "library that cryptogrep found."
            },
            "defaultConfiguration": {"level": "note"},
            "properties": {"tags": ["cryptography"]},
        }
    ]


def test_labels() -> None:
    assert sarif.label(finding(DES)) == "DES"
    assert sarif.label(finding(AEAD)) == "AEAD"
    assert sarif.label(finding(Classification(), text="SSL_library_init")) == (
        "'SSL_library_init'"
    )
    assert sarif.label(finding(None, text="my_crypto_init")) == "'my_crypto_init'"


def test_a_violation_is_one_error_per_rule() -> None:
    assert results(finding(DES)) == [
        ("p/DES", "error", "DES: No DES."),
        ("p/WEAK", "error", "DES: Too weak."),
    ]


def test_an_unknown_status_is_one_result_per_policy() -> None:
    assert results(finding(AEAD)) == [
        (
            "p/unknown",
            "note",
            "AEAD: cannot tell whether this use violates policy 'p', because "
            "its family is not known.",
        ),
        (
            "q/unknown",
            "warning",
            "AEAD: cannot tell whether this use violates policy 'q', because "
            "its family is not known.",
        ),
    ]


def test_unknown_facts_are_named_in_alphabetical_order() -> None:
    old = Conditions(
        (
            ("quantum_safe", Flag(False)),
            ("algorithm", Text(frozenset({"DES"}))),
        )
    )
    policy = Policy("r", "R", (rule("X", "X.", old), rule("Y", "Y.", family("DES"))))
    ((_, _, message),) = results(finding(AEAD), (policy,))
    assert message.endswith(
        "because its algorithm, family and quantum_safe are not known."
    )


def test_ok_gives_no_result() -> None:
    assert results(finding(AES_GCM), (P,)) == []
    assert [r[0] for r in results(finding(AES_GCM), (P, Q))] == ["q/AES"]


def test_shown_statuses_filter_results() -> None:
    assert results(finding(AEAD), shown=frozenset({Status.VIOLATION})) == []
    assert [
        r[0] for r in results(finding(DES), shown=frozenset({Status.VIOLATION}))
    ] == [
        "p/DES",
        "p/WEAK",
    ]
    assert results(finding(DES), shown=frozenset({Status.UNKNOWN})) == []


def test_without_policies_every_finding_is_a_note() -> None:
    assert results(finding(DES), ()) == [
        ("crypto-use", "note", "DES (block cipher, encrypt).")
    ]
    assert results(finding(AEAD), ()) == [("crypto-use", "note", "AEAD.")]
    assert results(finding(Classification(), text="SSL_library_init"), ()) == [
        ("crypto-use", "note", "'SSL_library_init' (library).")
    ]
    assert results(finding(None, text="my_crypto_init"), ()) == [
        ("crypto-use", "note", "'my_crypto_init'.")
    ]


def test_related_locations_come_from_evidence() -> None:
    file = SourceFile(SRC / "a.go", LocalOrigin())
    at = [Location(file, line, 1, line, 5) for line in range(10, 14)]
    evidence = (
        Evidence(1, None, at[0], "aes.NewCipher(k)"),
        Evidence(2, "AES", None, None),
        Evidence(2, None, at[1], "hash", property="hash.name"),
        Evidence(1, None, at[2], "SHA256", type_argument=True),
        Evidence(None, None, at[3], "block"),
    )
    assert sarif.related(finding(DES, evidence=evidence)) == [
        (at[0], "argument 1"),
        (at[1], "argument 2, property 'hash.name'"),
        (at[2], "type argument 1"),
        (at[3], "receiver"),
    ]


SHA = "0123456789abcdef0123456789abcdef01234567"
VERSION = "1.2.3"


def document(
    findings: list[Finding],
    policies: tuple[Policy, ...] = (P, Q),
    shown: frozenset[Status] = ALL,
    working_directory: Path = SRC,
) -> dict[str, Any]:
    checker = Checker(policies, REGISTRY) if policies else None
    log = sarif.document(
        findings,
        checker,
        shown,
        tool_version=VERSION,
        working_directory=working_directory,
    )
    validate_sarif(log)
    return log


def remote(name: str) -> SourceFile:
    root = ANCHOR / "tmp" / name
    origin = GitOrigin(f"https://github.com/o/{name}", SHA, root, Host.GITHUB)
    return SourceFile(root / "dir name" / "a.go", origin)


def test_the_log() -> None:
    log = document([finding(DES)])
    (run,) = log["runs"]
    assert log["$schema"] == sarif.SCHEMA_URI
    assert log["version"] == "2.1.0"
    assert list(log) == ["$schema", "version", "runs"]
    assert run["tool"] == {
        "driver": {
            "name": "cryptogrep",
            "semanticVersion": VERSION,
            "informationUri": "https://github.com/trailofbits/cryptogrep",
            "rules": sarif.rules((P, Q)),
        }
    }
    assert run["invocations"] == [
        {"executionSuccessful": True, "workingDirectory": {"uri": f"{SRC_URI}/"}}
    ]
    assert run["columnKind"] == "unicodeCodePoints"
    assert "originalUriBaseIds" not in run
    assert "versionControlProvenance" not in run
    assert run["results"][0] == {
        "ruleId": "p/DES",
        "ruleIndex": 0,
        "level": "error",
        "message": {"text": "DES: No DES."},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": f"{SRC_URI}/a.go"},
                    "region": {
                        "startLine": 3,
                        "startColumn": 2,
                        "endLine": 3,
                        "endColumn": 15,
                    },
                }
            }
        ],
    }
    assert [(r["ruleId"], r["ruleIndex"]) for r in run["results"]] == [
        ("p/DES", 0),
        ("p/WEAK", 1),
    ]


def test_the_root_directory_as_working_directory() -> None:
    log = document([finding(DES)], working_directory=ANCHOR)
    (invocation,) = log["runs"][0]["invocations"]
    assert invocation["workingDirectory"] == {"uri": ANCHOR.as_uri()}


def test_an_inventory_log() -> None:
    (run,) = document([finding(DES), finding(AEAD)], ())["runs"]
    assert run["tool"]["driver"]["rules"] == sarif.rules(())
    assert [(r["ruleId"], r["ruleIndex"], r["level"]) for r in run["results"]] == [
        ("crypto-use", 0, "note"),
        ("crypto-use", 0, "note"),
    ]


def test_results_follow_findings_then_policies() -> None:
    (run,) = document([finding(AEAD), finding(DES)])["runs"]
    assert [r["ruleId"] for r in run["results"]] == [
        "p/unknown",
        "q/unknown",
        "p/DES",
        "p/WEAK",
    ]
    assert [r["ruleIndex"] for r in run["results"]] == [3, 5, 0, 1]


def test_a_log_without_results_lists_every_rule() -> None:
    (run,) = document([finding(AES_GCM)], (P,))["runs"]
    assert run["results"] == []
    assert len(run["tool"]["driver"]["rules"]) == 4


def test_a_remote_file_is_relative_to_its_commit() -> None:
    (run,) = document([finding(DES, file=remote("r"))])["runs"]
    physical = run["results"][0]["locations"][0]["physicalLocation"]
    assert physical["artifactLocation"] == {
        "uri": "dir%20name/a.go",
        "uriBaseId": "REPO1",
    }
    assert run["originalUriBaseIds"] == {
        "REPO1": {"uri": f"https://github.com/o/r/blob/{SHA}/"}
    }
    assert run["versionControlProvenance"] == [
        {
            "repositoryUri": "https://github.com/o/r",
            "revisionId": SHA,
            "mappedTo": {"uriBaseId": "REPO1"},
        }
    ]


def test_local_and_remote_files() -> None:
    findings = [
        finding(DES, file=remote("r")),
        finding(DES),
        finding(DES, file=remote("s")),
        finding(AEAD, file=remote("r")),
    ]
    (run,) = document(findings, (P,))["runs"]
    artifacts = [
        r["locations"][0]["physicalLocation"]["artifactLocation"]
        for r in run["results"]
    ]
    assert artifacts == [
        {"uri": "dir%20name/a.go", "uriBaseId": "REPO1"},
        {"uri": "dir%20name/a.go", "uriBaseId": "REPO1"},
        {"uri": f"{SRC_URI}/a.go"},
        {"uri": f"{SRC_URI}/a.go"},
        {"uri": "dir%20name/a.go", "uriBaseId": "REPO2"},
        {"uri": "dir%20name/a.go", "uriBaseId": "REPO2"},
        {"uri": "dir%20name/a.go", "uriBaseId": "REPO1"},
    ]
    assert run["originalUriBaseIds"] == {
        "REPO1": {"uri": f"https://github.com/o/r/blob/{SHA}/"},
        "REPO2": {"uri": f"https://github.com/o/s/blob/{SHA}/"},
    }
    assert [p["repositoryUri"] for p in run["versionControlProvenance"]] == [
        "https://github.com/o/r",
        "https://github.com/o/s",
    ]


def test_related_locations() -> None:
    file = SourceFile(SRC / "my dir/é#%.go", LocalOrigin())
    artifact = {"uri": f"{SRC_URI}/my%20dir/%C3%A9%23%25.go"}
    evidence = (
        Evidence(1, None, Location(file, 1, 5, 1, 21), "aes.NewCipher(k)"),
        Evidence(None, None, Location(file, 2, 1, 2, 6), "block"),
    )
    source = SourceFile(SRC / "my dir/a.go", LocalOrigin())
    (run,) = document([finding(DES, file=source, evidence=evidence)], (P,))["runs"]
    result = run["results"][0]
    assert result["locations"][0]["physicalLocation"]["artifactLocation"] == {
        "uri": f"{SRC_URI}/my%20dir/a.go"
    }
    assert result["relatedLocations"] == [
        {
            "id": 1,
            "message": {"text": "argument 1"},
            "physicalLocation": {
                "artifactLocation": artifact,
                "region": {
                    "startLine": 1,
                    "startColumn": 5,
                    "endLine": 1,
                    "endColumn": 21,
                },
            },
        },
        {
            "id": 2,
            "message": {"text": "receiver"},
            "physicalLocation": {
                "artifactLocation": artifact,
                "region": {
                    "startLine": 2,
                    "startColumn": 1,
                    "endLine": 2,
                    "endColumn": 6,
                },
            },
        },
    ]
    assert (
        "relatedLocations"
        not in document([finding(DES)], (P,))["runs"][0]["results"][0]
    )


FIXTURES = Path(__file__).parent / "fixtures"
POLICY_FILES = [
    Path(__file__).parents[1] / "policies" / f"{name}.json"
    for name in ("legacy", "ecc-128", "quantum-vulnerable")
]


def test_the_fixtures() -> None:
    findings = create_scanner().scan([FIXTURES]).findings
    policies = load_policies(POLICY_FILES, REGISTRY)
    log = document(findings, policies, working_directory=FIXTURES.parent)
    assert log["runs"][0]["results"]
    document(findings, (), working_directory=FIXTURES.parent)
    lines: dict[Path, list[str]] = {}
    for f in findings:
        at = f.location
        if at.start_line != at.end_line:
            continue
        if at.path not in lines:
            lines[at.path] = at.path.read_text(encoding="utf-8").splitlines()
        line = lines[at.path][at.start_line - 1]
        assert line[at.start_column - 1 : at.end_column - 1] == f.text, at
