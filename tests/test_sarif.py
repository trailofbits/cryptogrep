from __future__ import annotations

import copy
from typing import Any

import pytest
from sarif import errors, github_errors, validate_sarif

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
