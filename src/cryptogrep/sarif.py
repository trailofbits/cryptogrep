"""
SARIF 2.1.0 output: policy violations and unknown statuses, or without a
policy every finding, as results that GitHub code scanning and SARIF viewers
read.

Each rule of a policy is a SARIF rule `<policy>/<rule id>`, and each policy
has one more, `<policy>/unknown`, for findings whose status under it is
unknown. Without a policy there is one rule, `crypto-use`.
"""

from __future__ import annotations

from collections.abc import Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .classification import NOT_AN_ASSET
from .model import Finding, Location
from .policy import Checker, Policy, PolicyResult, Status
from .remote import GitOrigin

SCHEMA_URI = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/"
    "sarif-schema-2.1.0.json"
)
VERSION = "2.1.0"
TOOL = "cryptogrep"
INFORMATION_URI = "https://github.com/trailofbits/cryptogrep"
# Location columns count code points.
COLUMN_KIND = "unicodeCodePoints"
# The base of the files of the n-th remote repository, from 1.
BASE = "REPO{number}"

INVENTORY_RULE = "crypto-use"
UNKNOWN_RULE = "unknown"

ERROR = "error"
WARNING = "warning"
NOTE = "note"

# The texts of rules and results.
UNKNOWN_SHORT = "A use whose status under policy '{policy}' is unknown."
UNKNOWN_FULL = (
    "cryptogrep cannot tell whether the use violates a rule of policy "
    "'{policy}' ({description}), because a fact that the rule names is not "
    "known."
)
INVENTORY_SHORT = "A use of a cryptographic library."
INVENTORY_FULL = (
    "A call, type, constant or other name of a cryptographic library that "
    "cryptogrep found."
)
RULE_HELP = "{message}\n\nPolicy '{policy}': {description}"
RULE_SOURCES = "\nSource: {sources}"
VIOLATION_MESSAGE = "{label}: {message}"
UNKNOWN_MESSAGE = (
    "{label}: cannot tell whether this use violates policy '{policy}', because "
    "its {facts} {verb} not known."
)
INVENTORY_MESSAGE = "{label}{details}."
ARGUMENT = "argument {position}"
TYPE_ARGUMENT = "type argument {position}"
PROPERTY = "argument {position}, property '{property}'"
RECEIVER = "receiver"


def document(
    findings: Sequence[Finding],
    checker: Checker | None,
    shown: AbstractSet[Status],
    *,
    tool_version: str,
    working_directory: Path,
) -> dict[str, Any]:
    """
    A SARIF log with one run: the rules of the checker's policies (or the
    inventory rule without a checker) and the results of `findings` in
    order. A local file is its absolute `file://` URI; a file of a remote
    repository is relative to a base, `REPO1`, `REPO2`, ..., that is the
    permalink of the scanned commit, in the order the results first name
    them. `working_directory` is the directory the scan ran in.
    """
    policies = () if checker is None else checker.policies
    descriptors = rules(policies)
    index = {rule["id"]: i for i, rule in enumerate(descriptors)}
    bases: dict[GitOrigin, str] = {}

    def physical(location: Location) -> dict[str, Any]:
        origin = location.file.origin
        if isinstance(origin, GitOrigin):
            base = bases.setdefault(origin, BASE.format(number=len(bases) + 1))
            artifact = {"uri": origin.relative_uri(location.path), "uriBaseId": base}
        else:
            artifact = {"uri": location.path.as_uri()}
        return {
            "artifactLocation": artifact,
            "region": {
                "startLine": location.start_line,
                "startColumn": location.start_column,
                "endLine": location.end_line,
                "endColumn": location.end_column,
            },
        }

    found: list[dict[str, Any]] = []
    for finding in findings:
        for result in results(finding, checker, shown):
            data: dict[str, Any] = {
                "ruleId": result.rule_id,
                "ruleIndex": index[result.rule_id],
                "level": result.level,
                "message": {"text": result.message},
                "locations": [{"physicalLocation": physical(finding.location)}],
            }
            linked = [
                {
                    "id": i,
                    "message": {"text": text},
                    "physicalLocation": physical(location),
                }
                for i, (location, text) in enumerate(related(finding), 1)
            ]
            if linked:
                data["relatedLocations"] = linked
            found.append(data)
    directory = working_directory.as_uri()
    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": TOOL,
                "semanticVersion": tool_version,
                "informationUri": INFORMATION_URI,
                "rules": descriptors,
            }
        },
        "invocations": [
            {
                "executionSuccessful": True,
                "workingDirectory": {
                    "uri": directory if directory.endswith("/") else directory + "/"
                },
            }
        ],
    }
    if bases:
        run["originalUriBaseIds"] = {
            base: {"uri": origin.base_uri} for origin, base in bases.items()
        }
        run["versionControlProvenance"] = [
            {
                "repositoryUri": origin.web_url,
                "revisionId": origin.commit,
                "mappedTo": {"uriBaseId": base},
            }
            for origin, base in bases.items()
        ]
    run["columnKind"] = COLUMN_KIND
    run["results"] = found
    return {"$schema": SCHEMA_URI, "version": VERSION, "runs": [run]}


def rules(policies: Sequence[Policy]) -> list[dict[str, Any]]:
    """
    The rule descriptors: for each policy in order its rules in file order,
    then its unknown rule; without policies the inventory rule.
    """
    if not policies:
        return [
            _rule(INVENTORY_RULE, INVENTORY_SHORT, INVENTORY_FULL, INVENTORY_FULL, NOTE)
        ]
    found: list[dict[str, Any]] = []
    for policy in policies:
        tags = [policy.name]
        for rule in policy.rules:
            help = RULE_HELP.format(
                message=rule.message,
                policy=policy.name,
                description=policy.description,
            )
            sources = [s for s in (rule.source, policy.source) if s is not None]
            if sources:
                help += RULE_SOURCES.format(sources="; ".join(sources))
            found.append(
                _rule(
                    f"{policy.name}/{rule.id}",
                    rule.message,
                    rule.message,
                    help,
                    ERROR,
                    tags,
                )
            )
        full = UNKNOWN_FULL.format(policy=policy.name, description=policy.description)
        found.append(
            _rule(
                f"{policy.name}/{UNKNOWN_RULE}",
                UNKNOWN_SHORT.format(policy=policy.name),
                full,
                full,
                NOTE,
                tags,
            )
        )
    return found


def _rule(
    id: str, short: str, full: str, help: str, level: str, tags: Sequence[str] = ()
) -> dict[str, Any]:
    return {
        "id": id,
        "shortDescription": {"text": short},
        "fullDescription": {"text": full},
        "help": {"text": help},
        "defaultConfiguration": {"level": level},
        "properties": {"tags": ["cryptography", *tags]},
    }


def label(finding: Finding) -> str:
    """
    How a result's message names the finding: its Algorithm column, else its
    Type column unless that is `library`, else its text in single quotes.
    """
    columns = finding.columns
    if columns.algorithm:
        return columns.algorithm
    if columns.type and columns.type != NOT_AN_ASSET:
        return columns.type
    return f"'{finding.text}'"


@dataclass(frozen=True)
class Result:
    """A SARIF result of a finding, without its locations."""

    rule_id: str
    level: str
    message: str


def results(
    finding: Finding, checker: Checker | None, shown: AbstractSet[Status]
) -> list[Result]:
    """
    The finding's results: without a checker, one inventory note; else, for
    each policy in order, one error per violated rule or one result for an
    unknown status (a warning if a rule with `flag_unknown` is undecided),
    for the `shown` statuses. An ok status gives none.
    """
    if checker is None:
        return [Result(INVENTORY_RULE, NOTE, _inventory_message(finding))]
    found: list[Result] = []
    for result in checker.results(finding):
        if result.status not in shown:
            continue
        policy = result.policy.name
        if result.status is Status.VIOLATION:
            found += [
                Result(
                    f"{policy}/{r.rule.id}",
                    ERROR,
                    VIOLATION_MESSAGE.format(
                        label=label(finding), message=r.rule.message
                    ),
                )
                for r in result.rules
            ]
        elif result.status is Status.UNKNOWN:
            found.append(
                Result(
                    f"{policy}/{UNKNOWN_RULE}",
                    WARNING if result.flagged else NOTE,
                    _unknown_message(finding, result),
                )
            )
    return found


def _inventory_message(finding: Finding) -> str:
    name = label(finding)
    columns = finding.columns
    cells = [c for c in (columns.type, finding.report_operation) if c and c != name]
    details = f" ({', '.join(cells)})" if cells else ""
    return INVENTORY_MESSAGE.format(label=name, details=details)


def _unknown_message(finding: Finding, result: PolicyResult) -> str:
    facts = sorted({name for r in result.rules for name in r.unknown})
    return UNKNOWN_MESSAGE.format(
        label=label(finding),
        policy=result.policy.name,
        facts=_join(facts),
        verb="is" if len(facts) == 1 else "are",
    )


def _join(names: Sequence[str]) -> str:
    """`a`, `a and b`, `a, b and c`."""
    if len(names) <= 1:
        return "".join(names)
    return f"{', '.join(names[:-1])} and {names[-1]}"


def related(finding: Finding) -> list[tuple[Location, str]]:
    """
    Where the finding's argument values and receiver came from, each with
    what it is to the finding. Literal values have no location.
    """
    found: list[tuple[Location, str]] = []
    for evidence in finding.evidence:
        if evidence.location is None:
            continue
        if evidence.position is None:
            text = RECEIVER
        elif evidence.type_argument:
            text = TYPE_ARGUMENT.format(position=evidence.position)
        elif evidence.property is not None:
            text = PROPERTY.format(
                position=evidence.position, property=evidence.property
            )
        else:
            text = ARGUMENT.format(position=evidence.position)
        found.append((evidence.location, text))
    return found
