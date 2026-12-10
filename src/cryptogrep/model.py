from __future__ import annotations

import codecs
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

import tree_sitter


class Origin(Protocol):
    """
    Where scanned files come from. Turns a file location into a URI.
    Implementations must be immutable and hashable (frozen dataclasses), so
    that `Location` and `SourceFile` stay hashable.
    """

    def uri(self, path: Path, start_line: int, end_line: int) -> str: ...


@dataclass(frozen=True)
class LocalOrigin:
    """Files on the local file system: `file:///src/main.go#L3-L4`."""

    def uri(self, path: Path, start_line: int, end_line: int) -> str:
        return f"{path.as_uri()}#L{start_line}-L{end_line}"


@dataclass(frozen=True)
class SourceFile:
    """A file to scan. `path` is absolute and normalised (not symlink-resolved)."""

    path: Path
    origin: Origin

    def __post_init__(self) -> None:
        if not self.path.is_absolute():
            raise ValueError(f"'{self.path}': not an absolute path")


def _column(data: bytes, offset: int, byte_column: int) -> int:
    """Converts a tree-sitter byte column to a 1-based character column."""
    start = offset - byte_column
    if start == 0 and data.startswith(codecs.BOM_UTF8):
        # Editors don't show a byte order mark, so it takes up no column.
        start = min(len(codecs.BOM_UTF8), offset)
    line = data[start:offset]
    return len(line.decode("utf-8", errors="replace")) + 1


@dataclass(frozen=True)
class Location:
    """
    A range in a source file. Lines and columns are 1-based, and columns count
    characters (Unicode code points), so they match an editor. Columns are kept
    for precise output formats (e.g. SARIF) but are not shown to users.
    """

    file: SourceFile
    start_line: int
    start_column: int
    end_line: int
    end_column: int

    @staticmethod
    def from_node(file: SourceFile, data: bytes, node: tree_sitter.Node) -> Location:
        """Returns the location of `node` in `data`, the bytes it was parsed from."""
        return Location(
            file=file,
            start_line=node.start_point[0] + 1,
            start_column=_column(data, node.start_byte, node.start_point[1]),
            end_line=node.end_point[0] + 1,
            end_column=_column(data, node.end_byte, node.end_point[1]),
        )

    @property
    def path(self) -> Path:
        """The path the user sees: absolute, normalised, not symlink-resolved."""
        return self.file.path

    @property
    def fragment(self) -> str:
        """The host-independent display form used by text reports: `L3-L4`."""
        return f"L{self.start_line}-L{self.end_line}"

    @property
    def uri(self) -> str:
        """The location as a URI, e.g. `file:///src/main.go#L3-L4`."""
        return self.file.origin.uri(self.path, self.start_line, self.end_line)

    def __str__(self) -> str:
        return self.uri


@dataclass(frozen=True)
class Symbol:
    """
    A name exported by a module. `name` is relative to its module: `New` for
    `sha512.New` in Go, or `EVP_EncryptInit` and `Botan::HashFunction::create`
    in C/C++. `modules` is the set of module paths (Go import paths, C/C++
    header paths) that may export it.
    """

    name: str
    modules: frozenset[str]


@dataclass(frozen=True)
class UsageSite:
    """
    A place where a source file uses something that may belong to a library.
    `target` is the symbol the use refers to, and `text` is its source text.
    Method calls also resolve to symbols: once the plugin knows the receiver's
    type, `block.Encrypt(...)` becomes `Block.Encrypt` in `crypto/cipher`.
    """

    target: Symbol
    text: str
    location: Location

    def to_dict(self) -> dict[str, Any]:
        """
        Returns the site as JSON-compatible data. The location's file is left
        out: `from_dict` takes the file being scanned now, so cached sites
        always carry the current path and origin.
        """
        location = self.location
        return {
            "target": {
                "name": self.target.name,
                "modules": sorted(self.target.modules),
            },
            "text": self.text,
            "start_line": location.start_line,
            "start_column": location.start_column,
            "end_line": location.end_line,
            "end_column": location.end_column,
        }

    @staticmethod
    def from_dict(data: dict[str, Any], file: SourceFile) -> UsageSite:
        """Returns the site that `to_dict` serialized, located in `file`."""
        target = data["target"]
        return UsageSite(
            target=Symbol(target["name"], frozenset(target["modules"])),
            text=data["text"],
            location=Location(
                file=file,
                start_line=data["start_line"],
                start_column=data["start_column"],
                end_line=data["end_line"],
                end_column=data["end_column"],
            ),
        )


@dataclass(frozen=True)
class Definition:
    """A function exported by a library, used to build catalogs."""

    module: str
    name: str
    # The text matched against the generic keyword lists, e.g. "sha512.New".
    search_text: str


@dataclass(frozen=True)
class FileScan:
    """The result of scanning one file with a language plugin."""

    sites: list[UsageSite]
    # The paths whose contents determined the result, each with the SHA-256
    # of the bytes the plugin read: the scanned file itself and e.g. its
    # included headers. Paths that were looked up but did not exist or could
    # not be read (e.g. a missing local header) map to None, so that a cache
    # keyed on these digests notices when such a file appears. Recording the
    # bytes that were read, rather than hashing the files afterwards, keeps a
    # file that changes during a scan from being cached under its new
    # contents.
    dependencies: dict[Path, str | None] = field(default_factory=dict)


@dataclass(frozen=True)
class Finding:
    """
    A usage site that matched a catalog entry. `root` is the scanned
    directory that contains the file.
    """

    location: Location
    root: Path
    text: str
    library: str
    module: str
    api_type: str

    @property
    def relative_path(self) -> Path:
        return self.location.path.relative_to(self.root)

    def sort_key(self) -> tuple[str, int, int, str, str, str]:
        location = self.location
        return (
            str(location.path),
            location.start_line,
            location.start_column,
            self.library,
            self.module,
            self.api_type,
        )

    def to_dict(self) -> dict[str, str]:
        return {
            "uri": str(self.location),
            "text": self.text,
            "library": self.library,
            "module": self.module,
            "api_type": self.api_type,
        }
