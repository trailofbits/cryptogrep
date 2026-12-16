"""
Validation of SARIF logs against the official SARIF 2.1.0 JSON Schema, which
is copied into `data/sarif/2.1.0/` so that tests need no network, and
against the checks GitHub code scanning makes when it reads a log: the
GHxxxx and SARIF1004 rules of Microsoft's SARIF validator (sarif-sdk) that
apply to cryptogrep's output, and GitHub's documented limits.
"""

from __future__ import annotations

import functools
import json
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import jsonschema
from jsonschema.exceptions import ValidationError
from jsonschema.protocols import Validator

SCHEMA = Path(__file__).parent / "data" / "sarif" / "2.1.0" / "sarif-schema-2.1.0.json"

MAX_RUNS = 20
MAX_RESULTS = 25_000
MAX_RULES = 25_000
MAX_TAGS = 20
MAX_DESCRIPTION = 1024


@functools.cache
def _validator() -> Validator:
    return jsonschema.Draft4Validator(json.loads(SCHEMA.read_text()))


def errors(log: object) -> list[str]:
    """The schema errors of `log`, each with its JSON path."""
    found: list[ValidationError] = list(_validator().iter_errors(log))
    return sorted(f"{error.json_path}: {error.message}" for error in found)


def github_errors(log: dict[str, Any]) -> list[str]:
    """
    What GitHub code scanning would reject or not display in a log that is
    valid against the schema.
    """
    found: list[str] = []
    if not log.get("$schema", "").endswith("2.1.0.json"):
        found.append("$schema: does not end in '2.1.0.json'")
    runs = log["runs"]
    if len(runs) > MAX_RUNS:
        found.append(f"runs: more than {MAX_RUNS}")
    for i, run in enumerate(runs):
        found += _run_errors(run, f"$.runs[{i}]")
    return found


def _run_errors(run: dict[str, Any], where: str) -> list[str]:
    found: list[str] = []
    bases: dict[str, Any] = run.get("originalUriBaseIds", {})
    for name, base in bases.items():
        uri = base.get("uri", "")
        parts = urlsplit(uri)
        if (
            not parts.scheme
            or not uri.endswith("/")
            or parts.query
            or parts.fragment
            or ".." in parts.path.split("/")
        ):
            found.append(f"{where}.originalUriBaseIds.{name}: bad base '{uri}'")
    rules: list[dict[str, Any]] = run["tool"]["driver"].get("rules", [])
    if len(rules) > MAX_RULES:
        found.append(f"{where}: more than {MAX_RULES} rules")
    for i, rule in enumerate(rules):
        at = f"{where}.tool.driver.rules[{i}]"
        for key in ("shortDescription", "fullDescription"):
            text = rule.get(key, {}).get("text", "")
            if not text or len(text) > MAX_DESCRIPTION:
                found.append(f"{at}.{key}: empty or longer than {MAX_DESCRIPTION}")
        if not rule.get("help", {}).get("text"):
            found.append(f"{at}.help: no text")
        if len(rule.get("properties", {}).get("tags", [])) > MAX_TAGS:
            found.append(f"{at}.properties.tags: more than {MAX_TAGS}")
    results: list[dict[str, Any]] = run.get("results", [])
    if len(results) > MAX_RESULTS:
        found.append(f"{where}: more than {MAX_RESULTS} results")
    ids = [rule["id"] for rule in rules]
    directories = [
        invocation["workingDirectory"]["uri"]
        for invocation in run.get("invocations", [])
        if "workingDirectory" in invocation
    ]
    for i, result in enumerate(results):
        at = f"{where}.results[{i}]"
        if not result.get("message", {}).get("text"):
            found.append(f"{at}.message: no text")
        index = result.get("ruleIndex")
        if (
            index is None
            or not 0 <= index < len(ids)
            or ids[index] != result.get("ruleId")
        ):
            found.append(f"{at}: ruleIndex does not match ruleId")
        if not result.get("locations"):
            found.append(f"{at}: no location")
        for key in ("locations", "relatedLocations"):
            for j, location in enumerate(result.get(key, [])):
                found += _location_errors(
                    location, bases, directories, f"{at}.{key}[{j}]"
                )
    return found


def _location_errors(
    location: dict[str, Any], bases: dict[str, Any], directories: list[str], at: str
) -> list[str]:
    found: list[str] = []
    physical = location.get("physicalLocation", {})
    if "startLine" not in physical.get("region", {}):
        found.append(f"{at}: no startLine")
    artifact = physical.get("artifactLocation", {})
    uri: str = artifact.get("uri", "")
    scheme = urlsplit(uri).scheme
    if "uriBaseId" in artifact:
        if scheme or uri.startswith("/"):
            found.append(f"{at}: '{uri}' with a base is not a relative path")
        if artifact["uriBaseId"] not in bases:
            found.append(f"{at}: base '{artifact['uriBaseId']}' is not defined")
    elif scheme != "file":
        found.append(f"{at}: '{uri}' is neither a file URI nor relative to a base")
    elif not any(uri.startswith(directory) for directory in directories):
        found.append(f"{at}: '{uri}' is not under a working directory")
    return found


def validate_sarif(log: dict[str, Any]) -> None:
    """Fails with every error if `log` is not a valid SARIF log for GitHub."""
    found = errors(log) or github_errors(log)
    assert not found, "\n".join(found)
