from __future__ import annotations

import codecs
from dataclasses import dataclass, field
from pathlib import Path

import tree_sitter


@dataclass(frozen=True)
class Span:
    """
    A 1-based source range. Columns count characters (Unicode code points),
    not bytes, so they match what an editor shows.
    """

    start_line: int
    start_column: int
    end_line: int
    end_column: int

    @staticmethod
    def from_node(data: bytes, node: tree_sitter.Node) -> Span:
        """Returns the span of `node` in `data`, the bytes it was parsed from."""
        return Span(
            start_line=node.start_point[0] + 1,
            start_column=_column(data, node.start_byte, node.start_point[1]),
            end_line=node.end_point[0] + 1,
            end_column=_column(data, node.end_byte, node.end_point[1]),
        )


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
    A range in a file. `path` is absolute and normalised, but symlinks are
    not resolved, so it is the path the user sees.
    """

    path: Path
    span: Span

    @property
    def uri(self) -> str:
        """The location as a URI, e.g. `file:///src/main.go#L3C5-L3C15`."""
        span = self.span
        return (
            f"{self.path.as_uri()}#L{span.start_line}C{span.start_column}"
            f"-L{span.end_line}C{span.end_column}"
        )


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


@dataclass(frozen=True)
class FileScan:
    """The result of scanning one file with a language plugin."""

    sites: list[UsageSite]
    # Other files whose contents affected the result (e.g. included headers).
    dependencies: frozenset[Path] = field(default_factory=frozenset)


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
        span = self.location.span
        return (
            str(self.location.path),
            span.start_line,
            span.start_column,
            self.library,
            self.module,
            self.api_type,
        )

    def to_dict(self) -> dict[str, str | int]:
        span = self.location.span
        return {
            "uri": self.location.uri,
            "path": str(self.location.path),
            "relative_path": str(self.relative_path),
            "start_line": span.start_line,
            "start_column": span.start_column,
            "end_line": span.end_line,
            "end_column": span.end_column,
            "text": self.text,
            "library": self.library,
            "module": self.module,
            "api_type": self.api_type,
        }
