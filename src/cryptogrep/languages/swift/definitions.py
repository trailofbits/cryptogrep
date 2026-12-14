"""
What a Swift symbol graph (`*.symbols.json`, written by
`swift-symbolgraph-extract` or `swift build -emit-symbol-graph`) says a
module declares, for building catalogs. Symbol graphs are the compiler's
own list of a module's API, and they also give the Swift names of the C
declarations that a framework imports.
"""

from __future__ import annotations

import dataclasses
import errno
import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ...model import Definition, TypeRef

# Kinds of symbols that are types.
TYPE_KINDS = frozenset(
    {"swift.struct", "swift.class", "swift.enum", "swift.protocol", "swift.actor"}
)
CALLABLE_KINDS = frozenset({"swift.func", "swift.method", "swift.type.method"})
VALUE_KINDS = frozenset(
    {"swift.var", "swift.type.property", "swift.enum.case", "swift.property"}
)
SYNTHESIZED = "::SYNTHESIZED::"
# A Swift USR that names its module: `s:9CryptoKit…`.
SWIFT_USR = re.compile(r"s:(\d+)")
# The text of a type that is one named type, possibly optional, generic
# or opaque: `AES.GCM.SealedBox`, `SymmetricKey?`, `some HashFunction`.
NAMED_TYPE = re.compile(
    r"(?:some |any )?([A-Za-z_]\w*(?:<.*>)?(?:\.[A-Za-z_]\w*(?:<.*>)?)*)[?!]?"
)


class NotASymbolGraph(OSError):
    """A file named like a symbol graph that is not one."""

    def __init__(self, path: Path) -> None:
        super().__init__(errno.EINVAL, "not a symbol graph", str(path))


@dataclass(frozen=True)
class GraphType:
    """
    A type a symbol graph declares: its module and name, and for a type
    alias the USR of the type it stands for.
    """

    ref: TypeRef
    alias_of: str | None = None


def extended_modules(path: Path, data: dict[str, Any]) -> frozenset[str]:
    """
    The modules whose types a graph named `A@B.symbols.json` extends: B,
    if the graph adds public names to B's types (not only members that
    the standard library gives them).
    """
    for symbol in data["symbols"]:
        usr = symbol.get("identifier", {}).get("precise", "")
        public = symbol.get("accessLevel", "public") in ("public", "open")
        if public and SYNTHESIZED not in usr:
            return frozenset(path.name.removesuffix(".symbols.json").split("@")[1:])
    return frozenset()


def read_graph(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_bytes())
    except ValueError as e:
        raise NotASymbolGraph(path) from e
    if (
        not isinstance(data, dict)
        or not isinstance(data.get("module"), dict)
        or not isinstance(data["module"].get("name"), str)
        or not isinstance(data.get("symbols"), list)
    ):
        raise NotASymbolGraph(path)
    return data


def graph_types(data: dict[str, Any]) -> dict[str, GraphType]:
    """The types (and type aliases) a symbol graph declares, by USR."""
    module = data["module"]["name"]
    found: dict[str, GraphType] = {}
    for symbol in data["symbols"]:
        kind = symbol.get("kind", {}).get("identifier")
        usr = symbol.get("identifier", {}).get("precise")
        path = symbol.get("pathComponents")
        if not isinstance(usr, str) or not isinstance(path, list) or SYNTHESIZED in usr:
            continue
        name = ".".join(path)
        if kind in TYPE_KINDS:
            found[usr] = GraphType(TypeRef(module, name))
        elif kind == "swift.typealias":
            target = _alias_target(symbol)
            if target is not None:
                found[usr] = GraphType(TypeRef(module, name), target)
    return found


def _alias_target(symbol: dict[str, Any]) -> str | None:
    """
    The USR of the type a type alias stands for, if it stands for one named
    type: the last name of a dotted type (`Insecure.MD5Digest`), the type
    of a generic one (`HashedAuthenticationCode<SHA256>`). Arrays,
    dictionaries, tuples, functions and compositions give None.
    """
    fragments = symbol.get("declarationFragments", [])
    start = next(
        (
            index
            for index, fragment in enumerate(fragments)
            if fragment.get("kind") == "text" and "=" in fragment.get("spelling", "")
        ),
        None,
    )
    if start is None:
        return None
    spelled = fragments[start]["spelling"].split("=", 1)[1]
    spelled += "".join(f.get("spelling", "") for f in fragments[start + 1 :])
    spelled = spelled.strip()
    if not NAMED_TYPE.fullmatch(spelled) or any(c in spelled for c in "[(&-"):
        return None
    found: str | None = None
    after = False
    for fragment in fragments:
        kind = fragment.get("kind")
        spelling = fragment.get("spelling", "")
        if not after:
            after = kind == "text" and "=" in spelling
        elif kind == "typeIdentifier":
            usr = fragment.get("preciseIdentifier")
            found = usr if isinstance(usr, str) else None
        elif spelling.strip() != ".":
            break
    return found


class SymbolGraph:
    """
    One symbol graph, read with the types of every graph of the library
    (`types`, by USR), so that references between its modules resolve:

    - Names are the symbol's path (`AES.GCM.seal` for
      `seal(_:using:nonce:)`), labels its parameter names (`_` for an
      unlabeled one).
    - An `init` is no name of its own: its labels and parameter types are
      its type's.
    - Instance properties are fields; type properties, global variables
      and enum cases are values of their type.
    - Only public and open symbols are names.
    - Members that a type gets from a protocol of another module (the
      standard library's `map`, `contains`) are left out, as are
      operators, subscripts, associated types and unavailable symbols.
    - A type alias of a type the library declares is a type based on it;
      other aliases (`CCAlgorithm = UInt32`) are left out.
    - A graph named `A@B.symbols.json` holds module `A`'s extensions of
      module `B`'s types: they are `A`'s names, and references to `B`'s
      types (`extended`, the modules the library extends) keep module `B`.
    """

    def __init__(
        self,
        path: Path,
        types: dict[str, GraphType],
        extended: frozenset[str] = frozenset(),
    ) -> None:
        self.data = read_graph(path)
        self.module: str = self.data["module"]["name"]
        own = graph_types(self.data)
        self.types = {**types, **own}
        self.extended = extended | extended_modules(path, self.data)
        platform = self.data["module"].get("platform", {})
        system = platform.get("operatingSystem", {}).get("name", "")
        self.platform = {"ios": "iOS", "macosx": "macOS", "macos": "macOS"}.get(
            system, system
        )
        self.aliases: dict[str, str] = {}
        for graph_type in own.values():
            if graph_type.alias_of is not None:
                self.aliases[graph_type.ref.name] = graph_type.alias_of

    def definitions(self) -> list[Definition]:
        bases: dict[str, list[TypeRef]] = {}
        for relationship in self.data.get("relationships", []):
            if relationship.get("kind") not in ("conformsTo", "inheritsFrom"):
                continue
            # `targetFallback` (`CryptoKit.HashFunction`) names a type of
            # a module that the library extends.
            fallback = relationship.get("targetFallback")
            spelled = fallback.partition(".")[2] if isinstance(fallback, str) else None
            target = self.resolve_usr(relationship.get("target"), spelled or None)
            source = relationship.get("source")
            if target is not None and isinstance(source, str):
                bases.setdefault(source, []).append(target)
        # The extractor lists relationships in varying order, some twice.
        bases = {
            source: sorted(set(targets), key=lambda t: (t.module, t.name))
            for source, targets in bases.items()
        }
        found: list[Definition] = []
        returning: set[str] = set()
        void: set[int] = set()
        for symbol in self.data["symbols"]:
            definition = self.definition(symbol, bases)
            if definition is None:
                continue
            if definition.returns:
                returning.add(definition.name)
            elif _void(symbol):
                void.add(len(found))
            found.append(definition)
        # An overload that returns nothing (`seal(inPlace:…)`) cannot be
        # the one whose result code uses, so it does not make the others'
        # result unknown.
        return _shared_labels(
            [
                d
                for index, d in enumerate(found)
                if index not in void or d.name not in returning
            ]
        )

    def definition(
        self, symbol: dict[str, Any], bases: dict[str, list[TypeRef]]
    ) -> Definition | None:
        kind = symbol.get("kind", {}).get("identifier")
        usr = symbol.get("identifier", {}).get("precise", "")
        path = symbol.get("pathComponents")
        if not isinstance(path, list) or not path or not self.available(symbol):
            return None
        # Graphs extracted with internal symbols (which also keeps public
        # names that start with `_`, such as `AES._CBC`) list them too.
        if symbol.get("accessLevel", "public") not in ("public", "open"):
            return None
        if SYNTHESIZED in usr and not self.own_origin(usr.split(SYNTHESIZED)[0]):
            return None
        last = path[-1].split("(")[0]
        owner = ".".join(path[:-1])
        name = ".".join([*path[:-1], last])
        if kind in TYPE_KINDS:
            return Definition(
                self.module,
                name,
                is_type=True,
                bases=tuple(bases.get(usr, ())),
                is_interface=kind == "swift.protocol",
            )
        if kind == "swift.typealias":
            graph_type = self.types.get(usr)
            if graph_type is None or graph_type.alias_of is None:
                return None
            target = self.resolve_usr(graph_type.alias_of, None)
            if target is None:
                return None
            return Definition(self.module, name, is_type=True, bases=(target,))
        if kind == "swift.init":
            # A type of another module gets no parameters from this one.
            if not owner or self.local_type(owner) is None:
                return None
            labels, types = self.parameters(symbol, path[-1], owner)
            return Definition(
                self.module,
                owner,
                is_type=True,
                parameters=labels,
                parameter_types=types,
            )
        if kind in CALLABLE_KINDS:
            labels, types = self.parameters(symbol, path[-1], owner)
            signature = symbol.get("functionSignature", {})
            result = self.resolve(signature.get("returns", []), owner)
            return Definition(
                self.module,
                name,
                returns=(result,) if result is not None else (),
                parameters=labels,
                parameter_types=types,
            )
        if kind in VALUE_KINDS:
            if kind == "swift.enum.case":
                value_type = self.local_type(owner)
            else:
                value_type = self.resolve(_value_fragments(symbol), owner)
            return Definition(
                self.module,
                name,
                value_type=value_type,
                is_field=kind == "swift.property",
            )
        return None

    def available(self, symbol: dict[str, Any]) -> bool:
        """Whether a symbol is not unconditionally unavailable here."""
        for item in symbol.get("availability") or []:
            domain = item.get("domain")
            if item.get("isUnconditionallyUnavailable") and domain in (
                "*",
                self.platform,
            ):
                return False
        return True

    def own_origin(self, usr: str) -> bool:
        """
        Whether a USR is a C declaration's, or the graph's own module's or
        a module's that the library extends (CryptoKit's `HashFunction.hash`
        on CryptoExtras' `SHA512256`).
        """
        if usr.startswith("c:"):
            return True
        module = self.usr_module(usr)
        return module == self.module or module in self.extended

    @staticmethod
    def usr_module(usr: str) -> str | None:
        """The module a Swift USR names (`CryptoKit` in `s:9CryptoKit…`)."""
        match = SWIFT_USR.match(usr)
        if match is None:
            return None
        length = int(match.group(1))
        return usr[match.end() : match.end() + length]

    def local_type(self, name: str) -> TypeRef | None:
        """The type `name` of this graph's module, if it declares one."""
        ref = TypeRef(self.module, name)
        if any(t.ref == ref for t in self.types.values()):
            return ref
        return None

    def parameters(
        self, symbol: dict[str, Any], title: str, owner: str
    ) -> tuple[tuple[str, ...], tuple[frozenset[TypeRef] | None, ...]]:
        """
        The labels of a function (from its name, `seal(_:using:)`) and the
        catalog type each parameter takes: none for a parameter of any
        other type.
        """
        inside = title[title.find("(") + 1 : title.rfind(")")]
        labels = tuple(label for label in inside.split(":") if label)
        parameters = symbol.get("functionSignature", {}).get("parameters", [])
        types: list[frozenset[TypeRef] | None] = []
        for parameter in parameters[: len(labels)]:
            fragments = parameter.get("declarationFragments", [])
            start = next(
                (
                    index + 1
                    for index, fragment in enumerate(fragments)
                    if fragment.get("kind") == "text"
                    and ":" in fragment.get("spelling", "")
                ),
                0,
            )
            found = self.resolve(fragments[start:], owner)
            # Only the library's own types, and those of the modules it
            # extends, can be a catalog's parameter types; any other type
            # is no object of it.
            own = found is not None and (
                found.module == self.module or found.module in self.extended
            )
            types.append(frozenset({found}) if own and found else frozenset())
        return labels, tuple(types)

    def resolve(self, fragments: list[dict[str, Any]], owner: str) -> TypeRef | None:
        """
        The catalog type that type fragments name, if they name one type:
        `AES.GCM.SealedBox`, `SecKey?`, `some HashFunction`, `Self` (the
        owner) and `Self.Digest` (the owner's type alias). Collections,
        tuples, functions and generic parameters give None.
        """
        spelled = "".join(f.get("spelling", "") for f in fragments).strip()
        spelled = re.sub(r"^(inout |__owned |borrowing |consuming )", "", spelled)
        if not NAMED_TYPE.fullmatch(spelled):
            return None
        names: list[dict[str, Any]] = []
        depth = 0
        for fragment in fragments:
            if fragment.get("kind") == "typeIdentifier" and depth == 0:
                names.append(fragment)
            elif fragment.get("kind") == "text":
                spelling = fragment.get("spelling", "")
                depth += spelling.count("<") - spelling.count(">")
        if not names:
            return None
        if names[0].get("spelling") == "Self" and owner:
            rest = [f.get("spelling", "") for f in names[1:]]
            if not rest:
                return self.local_type(owner)
            alias = self.aliases.get(".".join([owner, *rest]))
            if alias is not None:
                return self.resolve_usr(alias, None)
            return self.local_type(".".join([owner, *rest]))
        last = names[-1]
        dotted = ".".join(f.get("spelling", "") for f in names)
        return self.resolve_usr(last.get("preciseIdentifier"), dotted)

    def resolve_usr(self, usr: object, spelled: str | None) -> TypeRef | None:
        """
        The type a USR names: a type of the library (a type alias resolved
        to its target), or with `spelled`, a type of a module this graph
        extends.
        """
        if not isinstance(usr, str):
            return None
        seen: set[str] = set()
        while usr not in seen:
            seen.add(usr)
            graph_type = self.types.get(usr)
            if graph_type is None:
                break
            if graph_type.alias_of is None:
                return graph_type.ref
            usr = graph_type.alias_of
        module = self.usr_module(usr)
        if spelled is not None and module is not None and module in self.extended:
            return TypeRef(module, spelled)
        return None


def _value_fragments(symbol: dict[str, Any]) -> list[dict[str, Any]]:
    """The type fragments of a property's or variable's declaration."""
    fragments = symbol.get("declarationFragments", [])
    start: int | None = None
    end = len(fragments)
    for index, fragment in enumerate(fragments):
        spelling = fragment.get("spelling", "")
        if fragment.get("kind") != "text":
            continue
        if start is None and ":" in spelling:
            start = index + 1
        elif start is not None and ("{" in spelling or "=" in spelling):
            end = index
            break
    if start is None:
        return []
    found = list(fragments[start:end])
    if end < len(fragments):
        spelling = fragments[end].get("spelling", "")
        head = spelling.split("{")[0].split("=")[0]
        if head.strip():
            found.append({**fragments[end], "spelling": head})
    return found


def _shared_labels(definitions: list[Definition]) -> list[Definition]:
    """
    The definitions with one list of labels for all overloads of a name:
    the longest overload's (of equally long ones, the one whose labels the
    other overloads share most, then the first in sorted order), followed
    by the labels it lacks, sorted, so that every label has a position of
    its own. Each overload's parameter types are at its labels' positions
    there; an unlabeled (`_`) parameter keeps its written position, as
    calls do. Swift passes arguments by label, so the overloads need not
    agree on positions: `HKDF.deriveKey(inputKeyMaterial:outputByteCount:)`
    passes `outputByteCount` at position 4 of
    `deriveKey(inputKeyMaterial:salt:info:outputByteCount:)`.
    """
    overloads: dict[str, list[Definition]] = {}
    for d in definitions:
        if d.parameters:
            overloads.setdefault(d.name, []).append(d)
    shared: dict[str, tuple[str, ...]] = {}
    for name, group in overloads.items():
        longest = max(sorted({d.parameters for d in group}), key=_score(group))
        missing = {
            label
            for d in group
            for label in d.parameters
            if label != "_" and label not in longest
        }
        shared[name] = (*longest, *sorted(missing))
    found: list[Definition] = []
    for d in definitions:
        labels = shared.get(d.name)
        if labels is None or labels == d.parameters:
            found.append(d)
            continue
        types: list[frozenset[TypeRef] | None] = [frozenset()] * len(labels)
        for index, label in enumerate(d.parameters):
            position = index if label == "_" else labels.index(label)
            if index < len(d.parameter_types) and position < len(types):
                types[position] = _union(types[position], d.parameter_types[index])
        found.append(
            dataclasses.replace(d, parameters=labels, parameter_types=tuple(types))
        )
    return found


def _score(
    group: list[Definition],
) -> Callable[[tuple[str, ...]], tuple[int, int]]:
    """Orders label lists by length, then by the labels other overloads share."""

    def score(labels: tuple[str, ...]) -> tuple[int, int]:
        named = {label for label in labels if label != "_"}
        return len(labels), sum(len(named & set(d.parameters)) for d in group)

    return score


def _union(
    a: frozenset[TypeRef] | None, b: frozenset[TypeRef] | None
) -> frozenset[TypeRef] | None:
    return None if a is None or b is None else a | b


def _void(symbol: dict[str, Any]) -> bool:
    """Whether a function returns nothing."""
    signature = symbol.get("functionSignature")
    if not isinstance(signature, dict):
        return False
    returns = signature.get("returns", [])
    spelled = "".join(f.get("spelling", "") for f in returns).strip()
    return spelled in ("", "()", "Void")
