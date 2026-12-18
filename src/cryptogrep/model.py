from __future__ import annotations

import codecs
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol

import tree_sitter

from cryptogrep.classification import Classification, Columns, Unknown

if TYPE_CHECKING:
    from .registry import Registry


class Origin(Protocol):
    """
    Where scanned files come from. Turns a file location into a URI, which
    names a single line once (`#L7`, not `#L7-L7`).
    Implementations must be immutable and hashable (frozen dataclasses), so
    that `Location` and `SourceFile` stay hashable.
    """

    def uri(self, path: Path, start_line: int, end_line: int) -> str: ...


@dataclass(frozen=True)
class LocalOrigin:
    """
    Files on the local file system: `file:///src/main.go#L3-L4`, and
    `file:///src/main.go#L7` for a single line.
    """

    def uri(self, path: Path, start_line: int, end_line: int) -> str:
        return f"{path.as_uri()}#{lines(start_line, end_line)}"


def lines(start_line: int, end_line: int) -> str:
    """Lines as a URI fragment names them: `L3-L4`, or `L7` for one line."""
    if start_line == end_line:
        return f"L{start_line}"
    return f"L{start_line}-L{end_line}"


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
    def from_node(
        file: SourceFile,
        data: bytes,
        node: tree_sitter.Node,
        offset: tuple[int, int] = (0, 0),
    ) -> Location:
        """
        Returns the location of `node` in `data`, the bytes it was parsed
        from. A node of a tree parsed from a part of `data` instead, which
        starts `offset[0]` bytes and `offset[1]` lines further into `data`
        than the part does, has the same columns.
        """
        shift, rows = offset
        return Location(
            file=file,
            start_line=node.start_point[0] + rows + 1,
            start_column=_column(data, node.start_byte + shift, node.start_point[1]),
            end_line=node.end_point[0] + rows + 1,
            end_column=_column(data, node.end_byte + shift, node.end_point[1]),
        )

    @property
    def path(self) -> Path:
        """The path the user sees: absolute, normalised, not symlink-resolved."""
        return self.file.path

    @property
    def fragment(self) -> str:
        """
        The host-independent display form used by text reports: `L3-L4`, or
        `L7` for a single line.
        """
        return lines(self.start_line, self.end_line)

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


# String literals longer than this are not captured as argument values
# (they are data, such as PEM blocks, not names of algorithms).
MAX_LITERAL = 256
# Object literals with more properties, and array literals with more
# elements, are not captured: they are data, not options.
MAX_PROPERTIES = 32
MAX_ITEMS = 32


@dataclass(frozen=True)
class Literal:
    """A string or integer literal argument, or a constant bound to one."""

    value: str | int


@dataclass(frozen=True)
class SiteValue:
    """
    The value that site number `site` of the same file scan names, or
    returns when called: `crypto.SHA256`, `elliptic.P256()`,
    `aes.NewCipher(k)`.
    """

    site: int


@dataclass(frozen=True)
class ObjectValue:
    """
    An object literal argument (`{ name: "AES-GCM", iv }`): the known
    values of its properties by name, in source order, None where a
    property's value is not known. Properties written before a spread
    (`{ name: "x", ...rest }`), which the spread may replace, are left out,
    as are properties with computed names and methods.
    """

    properties: tuple[tuple[str, Argument | None], ...]


@dataclass(frozen=True)
class ArrayValue:
    """
    An array literal argument (`["HS256", "RS256"]`): its elements' known
    values, None where not known (also for a spread element).
    """

    items: tuple[Argument | None, ...]


Argument = Literal | SiteValue | ObjectValue | ArrayValue


class Syntax(StrEnum):
    """What the source does with a symbol, independent of known arguments."""

    REFERENCE = "reference"
    CALL = "call"
    READ = "read"
    GETTER = "getter"
    WRITE = "write"
    PROPERTY_WRITE = "property-write"
    ARGUMENT = "argument"


@dataclass(frozen=True)
class UsageSite:
    """
    A place where a source file uses something that may belong to a library.
    `target` is the symbol the use refers to, and `text` is its source text.
    Method calls also resolve to symbols: once the plugin knows the receiver's
    type, `block.Encrypt(...)` becomes `Block.Encrypt` in `crypto/cipher`.

    `arguments` holds the known values of a call's arguments by position
    (index 0 is argument 1, a method's receiver not counted), None where a
    value is not known, without trailing Nones. A field that is written
    (`opts.minVersion = "TLSv1"`, or a key of an object literal of the
    field's type) carries the written value as argument 1. `receiver` is the value of
    the receiver of a member (`gcm` in `gcm.Seal`), if known.
    `syntax` records a reference, a call or a field access even if the
    argument values are all unknown. A standalone data property assignment
    differs from an object key supplied to a call. None means no syntax evidence.
    `construction` is set when the site constructs a value of the type it
    names, like a call (`new T(...)`, `T x(...)` in C++), rather than only
    naming the type. `type_arguments` holds the type arguments of a generic
    type or function that the site names (`HMAC<SHA256>`): the value of the
    site of each catalog type given, None where an argument names no
    catalog type, without trailing Nones. `null_arguments` records the
    one-based positions of direct null pointer constants, including trailing
    ones. Zero can also appear in `arguments` as an integer literal.
    """

    target: Symbol
    text: str
    location: Location
    arguments: tuple[Argument | None, ...] = ()
    receiver: SiteValue | None = None
    construction: bool = False
    syntax: Syntax | None = None
    type_arguments: tuple[SiteValue | None, ...] = ()
    null_arguments: tuple[int, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """
        Returns the site as JSON-compatible data. The location's file is left
        out: `from_dict` takes the file being scanned now, so cached sites
        always carry the current path and origin.
        """
        location = self.location
        data: dict[str, Any] = {
            "target": {
                "name": self.target.name,
                "modules": sorted(self.target.modules),
            },
            "text": self.text,
            "syntax": self.syntax,
            "start_line": location.start_line,
            "start_column": location.start_column,
            "end_line": location.end_line,
            "end_column": location.end_column,
        }
        if self.arguments:
            data["arguments"] = [_argument_data(a) for a in self.arguments]
        if self.null_arguments:
            data["null_arguments"] = list(self.null_arguments)
        if self.receiver is not None:
            data["receiver"] = self.receiver.site
        if self.construction:
            data["construction"] = True
        if self.type_arguments:
            data["type_arguments"] = [
                None if t is None else t.site for t in self.type_arguments
            ]
        return data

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
            arguments=tuple(map(_argument, data.get("arguments", ()))),
            null_arguments=tuple(data.get("null_arguments", ())),
            receiver=SiteValue(data["receiver"]) if "receiver" in data else None,
            construction=data.get("construction", False),
            syntax=Syntax(data["syntax"]) if data["syntax"] is not None else None,
            type_arguments=tuple(
                None if t is None else SiteValue(t)
                for t in data.get("type_arguments", ())
            ),
        )


def _argument_data(argument: Argument | None) -> dict[str, Any] | None:
    match argument:
        case Literal(value):
            return {"literal": value}
        case SiteValue(site):
            return {"site": site}
        case ObjectValue(properties):
            return {
                "object": [[name, _argument_data(value)] for name, value in properties]
            }
        case ArrayValue(items):
            return {"array": [_argument_data(item) for item in items]}
    return None


def _argument(data: dict[str, Any] | None) -> Argument | None:
    if data is None:
        return None
    if "literal" in data:
        return Literal(data["literal"])
    if "object" in data:
        return ObjectValue(
            tuple((name, _argument(value)) for name, value in data["object"])
        )
    if "array" in data:
        return ArrayValue(tuple(_argument(item) for item in data["array"]))
    return SiteValue(data["site"])


@dataclass(frozen=True)
class TypeRef:
    """A type in a catalog: the key of the module that declares it, and its name."""

    module: str
    name: str


@dataclass(frozen=True)
class Definition:
    """
    Something a library exports, used to build catalogs: a function, a type,
    a method or field of a type (`Block.Encrypt`), or a variable or constant.
    """

    module: str
    name: str
    # Set for types, with their base types (e.g. embedded interfaces).
    is_type: bool = False
    bases: tuple[TypeRef, ...] = ()
    # Result types of a function or method by position, None where unknown.
    returns: tuple[TypeRef | None, ...] = ()
    # The type of a field, variable or constant.
    value_type: TypeRef | None = None
    # Set for fields of struct types, which catalogs list only when asked to.
    is_field: bool = False
    # Set for interface types, whose methods a type defined from them keeps.
    is_interface: bool = False
    # The type a type is defined from, e.g. `Y` in Go's `type X Y`. X has
    # Y's fields and the members Y inherits, and Y's own methods only if Y
    # is an interface. Building a catalog resolves this into bases.
    defined_from: TypeRef | None = None
    # An object-like macro defined as another name, e.g. `EVP_MD_size` in
    # `#define EVP_MD_size EVP_MD_get_size`: listed only if the library
    # lists that name.
    alias_of: str | None = None
    # An object-like macro defined as a literal, e.g. `#define NID_sha256
    # 672`, or an enum value: listed only if selected.
    is_constant: bool = False
    # A constant that is an expression of other names, e.g. `#define C3
    # (C1 | C2)`: a constant only if each of them is a constant of the
    # library.
    constant_of: tuple[str, ...] = ()
    # A name that makes another definition available under this module and
    # name, e.g. Python's `from .base import Cipher as Cipher`: the library
    # lists the definition once, under the module with the shortest path
    # that exports it.
    reexport_of: TypeRef | None = None
    # Not part of the library's API where it is defined, e.g. Python's
    # `_hashlib.openssl_sha256`: listed only where a public module
    # re-exports it, as a type that listed definitions return, or if
    # selected.
    private: bool = False
    # The names of a function's, method's or type's (constructor's)
    # parameters in position order; names after a "*" entry can only be
    # given by name.
    parameters: tuple[str, ...] = ()
    # The 1-based position of a parameter whose value names the type of
    # the result, e.g. Java's `<T> T getKeySpec(Key key, Class<T> spec)`.
    named_type: int | None = None
    # A method that returns the object it is called on (TypeScript's
    # `this`): its result is its owner, and on a subtype that inherits it,
    # the subtype.
    returns_this: bool = False
    # The strings that a parameter of this overload is declared to take,
    # with the result type the overload gives for each: (1-based position,
    # string, result), e.g. `createCipheriv(algorithm: "aes-256-gcm", …):
    # CipherGCM`.
    literal_parameters: tuple[tuple[int, str, TypeRef | None], ...] = ()
    # The object types each parameter accepts, by position: none for a
    # parameter that takes no object (a string), None where unknown.
    parameter_types: tuple[frozenset[TypeRef] | None, ...] = ()
    # The literal value of a constant, e.g. "AES" for Java's
    # `static final String KEY_ALGORITHM_AES = "AES"`.
    value: str | int | None = None
    # The 1-based position of a method's variable-length parameter, e.g. 1
    # for Java's `setDigests(String... digests)`.
    varargs: int | None = None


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
    dependencies: dict[Path, str | None]


@dataclass(frozen=True)
class Evidence:
    """
    An argument value or receiver that a finding's classification was
    resolved with: the 1-based `position` of an argument (None for the
    receiver), and either the literal `value`, or the `location` and
    `text` of the site whose value it is. `property` is the property of an
    object argument that held the value, with dots for nested objects
    (`hash.name`), None when the value is the whole argument.
    `type_argument` is set when `position` counts type arguments, as in
    `HMAC<SHA256>`.
    """

    position: int | None
    value: str | int | None
    location: Location | None
    text: str | None
    property: str | None = None
    type_argument: bool = False

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {}
        if self.position is not None:
            data["position"] = self.position
        if self.type_argument:
            data["type_argument"] = True
        if self.property is not None:
            data["property"] = self.property
        if self.value is not None:
            data["value"] = self.value
        if self.location is not None:
            data["uri"] = str(self.location)
            data["text"] = self.text
        return data


@dataclass(frozen=True)
class Finding:
    """
    A usage site that matched a catalog symbol. `root` is the scanned
    directory that contains the file. `classification` is None if no
    classification file covers the symbol, else the symbol's classification
    with the facts that argument values and the receiver select filled in;
    `evidence` lists those values. `columns` is how text reports show it.
    `type_reference` is set when the symbol is a type that the site only
    names, such as a declaration or parameter type.
    """

    location: Location
    root: Path
    text: str
    library: str
    module: str
    symbol: str
    classification: Classification | None
    columns: Columns
    evidence: tuple[Evidence, ...] = ()
    type_reference: bool = False
    syntax: Syntax | None = None
    construction: bool = False

    @property
    def report_algorithm(self) -> str | None:
        """The name for scan exclusions and reports, if an algorithm applies."""
        if self.columns.algorithm:
            return self.columns.algorithm
        c = self.classification
        if c is None:
            return None
        if isinstance(c.curve, str):
            return c.curve
        if isinstance(c.group, str):
            return c.group
        if any(
            isinstance(v, Unknown) for v in (c.algorithm, c.curve, c.group, c.protocol)
        ):
            return "Unknown"
        return None

    @property
    def report_operation(self) -> str:
        """Show references without introducing a policy operation."""
        if self.syntax is Syntax.REFERENCE or self.type_reference:
            return "reference"
        c = self.classification
        if c is None or c.operation is not None:
            return self.columns.operation
        if self.syntax in (Syntax.READ, Syntax.GETTER):
            return "reference"
        if (
            self.construction
            and c.related_material == "domain-parameters"
            and (isinstance(c.curve, str) or isinstance(c.group, str))
        ):
            return "reference"
        return self.columns.operation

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
            self.symbol,
        )

    def to_dict(self, registry: Registry) -> dict[str, Any]:
        """
        Returns the finding as JSON-compatible data. `classification` is left
        out if the finding is unclassified, and `{}` if it is not a
        cryptographic asset.
        """
        data: dict[str, Any] = {
            "uri": str(self.location),
            "text": self.text,
            "library": self.library,
            "module": self.module,
            "symbol": self.symbol,
        }
        if self.classification is not None:
            data["classification"] = self.classification.to_dict(registry)
        arguments = [e.to_dict() for e in self.evidence if e.position is not None]
        if arguments:
            data["arguments"] = arguments
        receiver = next((e for e in self.evidence if e.position is None), None)
        if receiver is not None:
            data["receiver"] = receiver.to_dict()
        return data
