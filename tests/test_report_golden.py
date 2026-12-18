"""
Checks that the reports render byte for byte as cryptogrep 0.2's did. The
0.2 report code is taken from git history and run on the same findings, with
colors on. These deliberate differences are substituted into 0.2's source,
each asserted to occur exactly as often as stated in `SUBSTITUTIONS`:

1. Findings are shown by algorithm, type, operation and bits instead of
   one API type. Give the historical renderer each report's selected
   findings and displayed labels, including references and unresolved
   algorithms. The libraries report uses the four columns joined by tabs.
2. The libraries report has the columns Algorithm, Type, Operation, Bits
   and Calls, Bits and Calls right-aligned, and one row per (algorithm,
   type, operation, bits).
3. The hotspots report's kind is "Hotspots by algorithm", and it has the
   columns Relative path, Type and Calls, with one row per (path, type).
4. The algorithm report (0.2's API type report) replaces the columns
   Library and API with Type, Operation and Bits (Bits right-aligned), so
   its columns are Location, Type, Operation and Bits. Its glob is
   `fnmatchcase`, which equals 0.2's `PurePath.match` for values without
   `/`, which titles never contain; both are given `*`.
5. The location column of the algorithm report: 0.2 showed
   `path:line:column`, cryptogrep shows `path#L12-L14` (`path#L12` for one
   line).
6. Columns have no minimum widths: 0.2's minimum widths are replaced by
   the widths of the headers, which 0.2 did not count, so every column is as
   wide as its header or its widest cell.
7. Nothing is highlighted: 0.2's reporters get a deny list that matches
   nothing, since policies decide what is flagged. With flagged findings,
   0.2's reporters get a deny list matching exactly their rows or titles.
"""

import importlib
import re
import subprocess
import sys
from collections.abc import Callable, Iterator, Mapping, Sequence
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest

from cryptogrep.classification import Classification, Unknown, columns
from cryptogrep.model import Finding, LocalOrigin, Location, SourceFile
from cryptogrep.registry import default_registry
from cryptogrep.report import algorithm_report, hotspots_report, libraries_report
from cryptogrep.scanner import create_scanner

REPOSITORY = Path(__file__).parent.parent
FIXTURES = Path(__file__).parent / "fixtures"
COMMIT = "2ff9205"  # cryptogrep 0.2
PACKAGE = "cryptogrep_0_2"
# (0.2's text, the replacement, how often 0.2's text occurs)
SUBSTITUTIONS = [
    # 2. The libraries report's columns.
    (
        "        super().__init__(allow_list, deny_list)\n"
        "        self.column_widths = [50, 5]\n\n"
        "    def get_table(self, evd_types",
        "        super().__init__(allow_list, deny_list)\n"
        "        self.column_widths = [9, 4, 9, 4, 5]\n\n"
        "    def get_table(self, evd_types",
        1,
    ),
    (
        '.with_titles(["API type", "Calls"], color=Color.YELLOW)\n'
        "            .with_alignments([Alignment.LEFT, Alignment.RIGHT])",
        '.with_titles(["Algorithm", "Type", "Operation", "Bits", "Calls"], '
        "color=Color.YELLOW)\n"
        "            .with_alignments([Alignment.LEFT, Alignment.LEFT, "
        "Alignment.LEFT, Alignment.RIGHT, Alignment.RIGHT])",
        1,
    ),
    ("[evd_type, count]", '[*evd_type.split("\\t"), count]', 2),
    # 3. The hotspots report's kind and columns.
    ("(Hotspots by API type)", "(Hotspots by algorithm)", 2),
    (
        "        self.column_widths = [50, 5]\n\n    def get_table(self, src_paths",
        "        self.column_widths = [13, 4, 5]\n\n    def get_table(self, src_paths",
        1,
    ),
    (
        '.with_titles(["Relative path", "Calls"], color=Color.YELLOW)\n'
        "            .with_alignments([Alignment.LEFT, Alignment.RIGHT])",
        '.with_titles(["Relative path", "Type", "Calls"], color=Color.YELLOW)\n'
        "            .with_alignments([Alignment.LEFT, Alignment.LEFT, "
        "Alignment.RIGHT])",
        1,
    ),
    (
        "path_by_type[evd.evidence_type][relative_path] += 1",
        "path_by_type[evd.evidence_type][(str(relative_path), evd.type)] += 1",
        1,
    ),
    ("table.add_row([src_path, count])", "table.add_row([*src_path, count])", 1),
    # 4. The algorithm report's columns.
    (
        "self.column_widths = [25, 15, 15]",
        "self.column_widths = [8, 4, 9, 4]",
        1,
    ),
    (
        '.with_titles(["Location", "Library", "API"], color=Color.YELLOW)',
        '.with_titles(["Location", "Type", "Operation", "Bits"], color=Color.YELLOW)',
        1,
    ),
    (
        ".with_alignments([Alignment.LEFT, Alignment.LEFT, Alignment.LEFT])",
        ".with_alignments([Alignment.LEFT, Alignment.LEFT, Alignment.LEFT, "
        "Alignment.RIGHT])",
        1,
    ),
    (
        "table.add_row([location, evd.library_name, evd.matching_str])",
        "table.add_row([location, evd.type, evd.operation, evd.bits])",
        1,
    ),
    # 5. The location column.
    (
        'location = f"{evd.source_path.relative_to(evd.root_path)}"  # type: ignore\n'
        '            location += f":{evd.start_line}:{evd.start_column}"\n',
        'location = f"{evd.source_path.relative_to(evd.root_path)}"\n'
        '            location += f"#L{evd.start_line}"\n'
        "            if evd.end_line != evd.start_line:\n"
        '                location += f"-L{evd.end_line}"\n',
        1,
    ),
]
# 7. A deny list that matches nothing; an empty one would match everything.
NO_DENY_LIST = ["(?!)"]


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
    for old, new, count in SUBSTITUTIONS:
        assert source.count(old) == count, old
        source = source.replace(old, new)
    (package / "reporter.py").write_text(source)
    sys.path.insert(0, str(directory))
    try:
        # 0.2 colors only when stdout is a terminal.
        vars(importlib.import_module(f"{PACKAGE}.color"))["USE_COLOR"] = True
        yield importlib.import_module(f"{PACKAGE}.reporter")
    finally:
        sys.path.remove(str(directory))
        for name in [name for name in sys.modules if name.startswith(PACKAGE)]:
            del sys.modules[name]


def evidence(
    findings: Sequence[Finding], all_columns: bool = False, *, algorithms: bool = False
) -> list[SimpleNamespace]:
    """
    0.2's evidence for `findings`. Its type is the algorithm table's title,
    or with `all_columns` the four columns joined by tabs (1.).
    """
    return [
        SimpleNamespace(
            library_name=finding.library,
            evidence_type="\t".join(
                (
                    finding.columns.algorithm,
                    finding.columns.type,
                    finding.report_operation,
                    finding.columns.bits,
                )
            )
            if all_columns
            else (finding.columns.algorithm or "Unknown")
            if algorithms
            else title(finding),
            type=finding.columns.type,
            operation=finding.report_operation,
            bits=finding.columns.bits,
            source_path=finding.location.path,
            root_path=finding.root,
            start_line=finding.location.start_line,
            start_column=finding.location.start_column,
            end_line=finding.location.end_line,
            matching_str=finding.text,
        )
        for finding in findings
        if not algorithms or has_algorithm(finding)
    ]


def has_algorithm(finding: Finding) -> bool:
    c = finding.classification
    if finding.columns.algorithm:
        return True
    if c is None:
        return False
    return any(
        isinstance(v, Unknown) for v in (c.algorithm, c.curve, c.group, c.protocol)
    )


def title(finding: Finding) -> str:
    """The title of the finding's table in the hotspots report."""
    return finding.columns.algorithm or finding.columns.type or "unknown"


def finding(
    path: str, line: int, data: Mapping[str, object], library: str, text: str = "f"
) -> Finding:
    file = SourceFile(Path("/src") / path, LocalOrigin())
    classification = Classification.from_data(data)
    return Finding(
        location=Location(file, line, 5, line + 1, 9),
        root=Path("/src"),
        text=text,
        library=library,
        module="m",
        symbol="f",
        classification=classification,
        columns=columns(classification, default_registry()),
    )


def fixture_findings() -> list[Finding]:
    return create_scanner().scan([FIXTURES]).findings


def synthetic_findings() -> list[Finding]:
    """
    Ties, more than ten hotspots, cells wider than every column's header,
    and empty operation and bits cells, both unknown and absent.
    """
    findings = [
        finding(f"pkg/file{index:02}.go", line, SHA1, "crypto")
        for index in range(13)
        for line in range(1, 3 + index % 4)
    ]
    findings += [
        finding(
            "b.c",
            7,
            {"primitive": "block-cipher", "algorithm": "DES", "operation": "encrypt"},
            "OpenSSL",
        ),
        finding("a.c", 3, {"primitive": "hash", "algorithm": "SHA-256"}, "OpenSSL"),
        finding("a.c", 3, AES_256_GCM, "OpenSSL"),
        finding("a-b/c.c", 1, {"primitive": "hash", "algorithm": "SHA-256"}, "OpenSSL"),
        finding("a/b.c", 1, {"primitive": "hash", "algorithm": "SHA-256"}, "OpenSSL"),
        finding("c.c", 2, {"primitive": "block-cipher", "algorithm": "AES"}, "OpenSSL"),
        finding(
            "a/very/long/path/to/some/deeply/nested/source/file/main.cpp",
            123,
            {
                "primitive": "signature",
                "algorithm": "ECDSA",
                "operation": ["sign", "verify"],
            },
            "A library with a long name",
            "Botan::PK_Signer::sign_message_with_a_long_name",
        ),
        finding("d.c", 4, WIDE, "OpenSSL"),
    ]
    return findings


SHA1 = {"primitive": "hash", "algorithm": "SHA-1", "operation": "hash"}
AES_256_GCM = {
    "primitive": "aead",
    "algorithm": "AES-GCM",
    "key_bits": 256,
    "operation": "encrypt",
}
# Wider than the headers of the libraries report's columns.
WIDE = {
    "algorithm": ["ECDSA", "RSA"],
    "curve": "brainpoolP512r1",
    "hash": "SHA3-512",
    "key_bits": 4096,
    "operation": ["sign", "verify", "generate-key"],
}


Report = Callable[[ModuleType, list[SimpleNamespace]], str]

REPORTS: dict[str, tuple[Report, Callable[[list[Finding]], str]]] = {
    "libraries": (
        lambda module, evd: module.LibraryReporter(deny_list=NO_DENY_LIST).get_report(
            evd
        ),
        libraries_report,
    ),
    "hotspots": (
        lambda module, evd: module.HotspotReporter(deny_list=NO_DENY_LIST).get_report(
            evd
        ),
        hotspots_report,
    ),
    "algorithm": (
        lambda module, evd: module.ApiGlobReporter(
            "*", deny_list=NO_DENY_LIST
        ).get_report(evd),
        algorithm_report,
    ),
    "algorithm SHA-*": (
        lambda module, evd: module.ApiGlobReporter(
            "SHA-*", deny_list=NO_DENY_LIST
        ).get_report(evd),
        lambda findings: algorithm_report(findings, "SHA-*"),
    ),
}


@pytest.mark.parametrize("name", REPORTS)
@pytest.mark.parametrize("findings", [fixture_findings, synthetic_findings, list])
def test_reports_render_as_in_0_2(
    reporter: ModuleType, name: str, findings: Callable[[], list[Finding]]
) -> None:
    old, new = REPORTS[name]
    selected = findings()
    evd = evidence(
        selected,
        all_columns=name == "libraries",
        algorithms=name.startswith("algorithm"),
    )
    assert new(selected) == old(reporter, evd)


def test_synthetic_findings_cover_the_columns() -> None:
    cells = {finding.columns for finding in synthetic_findings()}
    assert {c.bits for c in cells} == {"", "56", "256", "128 or 256"}
    assert "" in {c.operation for c in cells}
    # Each column of the libraries report grows past its header's width.
    assert max(len(c.algorithm) for c in cells) > len("Algorithm")
    assert max(len(c.type) for c in cells) > len("Type")
    assert max(len(c.operation) for c in cells) > len("Operation")
    assert max(len(c.bits) for c in cells) > len("Bits")


def row(finding: Finding) -> str:
    columns = finding.columns
    cells = (columns.algorithm, columns.type, finding.report_operation, columns.bits)
    return "\t".join(cells)


FLAGGED_REPORTS: dict[
    str, tuple[Report, Callable[..., str], Callable[[Finding], str]]
] = {
    "libraries": (
        lambda module, evd: module.LibraryReporter(deny_list=DENY_LIST).get_report(evd),
        libraries_report,
        row,
    ),
    "hotspots": (
        lambda module, evd: module.HotspotReporter(deny_list=DENY_LIST).get_report(evd),
        hotspots_report,
        title,
    ),
}
FLAGGED = {
    "SHA-1\thash\thash\t",
    "DES\tblock cipher\tencrypt\t56",
    "SHA-1",
    "DES",
    "MD5\thash\thash\t",
    "MD5",
}
DENY_LIST = [f"^{re.escape(s)}$" for s in FLAGGED]


@pytest.mark.parametrize("name", FLAGGED_REPORTS)
@pytest.mark.parametrize("findings", [fixture_findings, synthetic_findings])
def test_flagged_reports_render_as_in_0_2(
    reporter: ModuleType, name: str, findings: Callable[[], list[Finding]]
) -> None:
    old, new, key = FLAGGED_REPORTS[name]
    selected = findings()
    evd = evidence(selected, all_columns=name == "libraries")
    report = new(selected, lambda finding: key(finding) in FLAGGED)
    assert "💥" in report
    assert report == old(reporter, evd)
