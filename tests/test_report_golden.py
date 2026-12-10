"""
Checks that the reports render byte for byte as cryptogrep 0.2's did. The
0.2 report code is taken from git history and run on the same findings, with
colors on. Only the location column of the api-type report differs: 0.2
showed `path:line:column`, cryptogrep now shows `path#L12-L14`.
"""

import importlib
import subprocess
import sys
from collections.abc import Callable, Iterator, Sequence
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest

from cryptogrep.model import Finding, LocalOrigin, Location, SourceFile
from cryptogrep.report import api_type_report, hotspots_report, libraries_report
from cryptogrep.scanner import create_scanner

REPOSITORY = Path(__file__).parent.parent
FIXTURES = Path(__file__).parent / "fixtures"
COMMIT = "2ff9205"  # cryptogrep 0.2
PACKAGE = "cryptogrep_0_2"
LOCATION_0_2 = (
    'location = f"{evd.source_path.relative_to(evd.root_path)}"  # type: ignore\n'
    '            location += f":{evd.start_line}:{evd.start_column}"\n'
)
LOCATION_NOW = (
    'location = f"{evd.source_path.relative_to(evd.root_path)}"\n'
    '            location += f"#L{evd.start_line}-L{evd.end_line}"\n'
)


def git_show(path: str) -> str:
    result = subprocess.run(
        ["git", "show", f"{COMMIT}:{path}"],
        cwd=REPOSITORY,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        pytest.fail(f"cannot read {path} at {COMMIT} (needs full git history)")
    return result.stdout


@pytest.fixture(scope="module")
def reporter(tmp_path_factory: pytest.TempPathFactory) -> Iterator[ModuleType]:
    """0.2's `reporter` module, imported from a temporary directory."""
    directory = tmp_path_factory.mktemp("cryptogrep-0.2")
    package = directory / PACKAGE
    package.mkdir()
    (package / "__init__.py").write_text("")
    # Evidence is only used in annotations; the tests pass plain objects.
    (package / "evidence.py").write_text("class Evidence:\n    pass\n")
    for name in ["ascii_table", "color", "error", "keyword_list"]:
        (package / f"{name}.py").write_text(git_show(f"src/cryptogrep/{name}.py"))
    source = git_show("src/cryptogrep/reporter.py")
    assert source.count(LOCATION_0_2) == 1
    (package / "reporter.py").write_text(source.replace(LOCATION_0_2, LOCATION_NOW))
    sys.path.insert(0, str(directory))
    try:
        # 0.2 colors only when stdout is a terminal.
        vars(importlib.import_module(f"{PACKAGE}.color"))["USE_COLOR"] = True
        yield importlib.import_module(f"{PACKAGE}.reporter")
    finally:
        sys.path.remove(str(directory))
        for name in [name for name in sys.modules if name.startswith(PACKAGE)]:
            del sys.modules[name]


def evidence(findings: Sequence[Finding]) -> list[SimpleNamespace]:
    return [
        SimpleNamespace(
            library_name=finding.library,
            evidence_type=finding.api_type,
            source_path=finding.location.path,
            root_path=finding.root,
            start_line=finding.location.start_line,
            start_column=finding.location.start_column,
            end_line=finding.location.end_line,
            matching_str=finding.text,
        )
        for finding in findings
    ]


def finding(
    path: str, line: int, api_type: str, library: str, text: str = "f"
) -> Finding:
    file = SourceFile(Path("/src") / path, LocalOrigin())
    return Finding(
        location=Location(file, line, 5, line + 1, 9),
        root=Path("/src"),
        text=text,
        library=library,
        module="m",
        api_type=api_type,
    )


def fixture_findings() -> list[Finding]:
    return create_scanner().scan([FIXTURES]).findings


def synthetic_findings() -> list[Finding]:
    """Ties, more than ten hotspots, denied types and wide cells."""
    findings = [
        finding(f"pkg/file{index:02}.go", line, "algorithm/hash/SHA1", "crypto")
        for index in range(13)
        for line in range(1, 3 + index % 4)
    ]
    findings += [
        finding("b.c", 7, "algorithm/symmetric/block-cipher/DES", "OpenSSL"),
        finding("a.c", 3, "algorithm/hash/SHA2", "OpenSSL"),
        finding("a.c", 3, "algorithm/symmetric/block-cipher/AES", "OpenSSL"),
        finding("a-b/c.c", 1, "algorithm/hash/SHA2", "OpenSSL"),
        finding("a/b.c", 1, "algorithm/hash/SHA2", "OpenSSL"),
        finding(
            "a/very/long/path/to/some/deeply/nested/source/file/main.cpp",
            123,
            "algorithm/asymmetric/signature/a-very-long-api-type-name/ECDSA",
            "A library with a long name",
            "Botan::PK_Signer::sign_message_with_a_long_name",
        ),
    ]
    return findings


Report = Callable[[ModuleType, list[SimpleNamespace]], str]

REPORTS: dict[str, tuple[Report, Callable[[list[Finding]], str]]] = {
    "libraries": (
        lambda module, evd: module.LibraryReporter().get_report(evd),
        libraries_report,
    ),
    "hotspots": (
        lambda module, evd: module.HotspotReporter().get_report(evd),
        hotspots_report,
    ),
    "api-type": (
        lambda module, evd: module.ApiGlobReporter("**/*").get_report(evd),
        api_type_report,
    ),
    "api-type hash/*": (
        lambda module, evd: module.ApiGlobReporter("hash/*").get_report(evd),
        lambda findings: api_type_report(findings, "hash/*"),
    ),
}


@pytest.mark.parametrize("name", REPORTS)
@pytest.mark.parametrize("findings", [fixture_findings, synthetic_findings, list])
def test_reports_render_as_in_0_2(
    reporter: ModuleType, name: str, findings: Callable[[], list[Finding]]
) -> None:
    old, new = REPORTS[name]
    selected = findings()
    assert new(selected) == old(reporter, evidence(selected))
