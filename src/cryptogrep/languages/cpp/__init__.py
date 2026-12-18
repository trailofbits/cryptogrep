from __future__ import annotations

import dataclasses
from collections.abc import Mapping
from pathlib import Path
from typing import NamedTuple

from loguru import logger

from ...catalog import Catalog
from ...model import (
    Argument,
    ArrayValue,
    Definition,
    FileScan,
    Location,
    ObjectValue,
    SiteValue,
    SourceFile,
    TypeRef,
    UsageSite,
)
from ...plugin import LanguagePlugin, Parsed
from ...treesitter import Captures, matches, node_text
from .branches import Spans, changed, variants
from .definitions import Definitions
from .walker import Walker


class Include(NamedTuple):
    name: str
    system: bool


def header_module(path: Path, root: Path) -> str:
    """
    Guesses the include path for a header: the part after an `include`
    directory if there is one, and otherwise the path relative to `root`.
    """
    parts = path.relative_to(root).parts
    if "include" in parts[:-1]:
        parts = parts[parts.index("include") + 1 :]
    return Path(*parts).as_posix()


class Plugin(LanguagePlugin):
    def __init__(self) -> None:
        super().__init__()
        # The digest and direct includes of each file read so far in this
        # scan, by its path and the grammar it was read with (None if it
        # could not be read). They depend only on the file's contents, so
        # they can be shared between scanned files.
        self._direct: dict[tuple[Path, str], tuple[str, list[Include]] | None]
        self._direct = {}
        # Whether a catalog declares each name under a set of modules, for
        # the catalog of the scan: files that include the same headers
        # share it.
        self._declared: tuple[Catalog, dict[frozenset[str], dict[str, bool]]] | None
        self._declared = None

    def start_scan(self) -> None:
        self._direct.clear()
        self._declared = None

    def scan_file(self, file: SourceFile, catalog: Catalog) -> FileScan:
        path = file.path.resolve()
        parsed = self.parse(file.path)
        captures = matches(self.queries[parsed.grammar], parsed.tree.root_node)
        includes = self._includes(parsed.data, captures)
        digest = self.digest(parsed.data)
        self._direct[path, parsed.grammar] = digest, includes
        # Headers that Objective-C files include are Objective-C too, with
        # `#import` and `@import`.
        header_grammar = "objc" if parsed.grammar == "objc" else None
        modules, headers = self._transitive_includes(path, includes, header_grammar)
        sites: list[UsageSite] = []
        # No catalog symbol can match without an include.
        if modules:
            parser = self.grammars[parsed.grammar]
            if self._declared is None or self._declared[0] is not catalog:
                self._declared = catalog, {}
            declared = self._declared[1].setdefault(modules, {})
            root = parsed.tree.root_node
            copies = [
                Parsed(data, parser.parse(data), parsed.grammar)
                for data in variants(parsed.data, root)
            ]
            # The parts that a copy parses differently: the copies walk only
            # those, and the file walks the rest.
            parts = {
                (part.start_byte, part.end_byte): part
                for copy in copies
                for part in changed(root, copy.tree.root_node)
            }
            spans = Spans(list(parts)) if parts else None
            walker = Walker(
                file,
                parsed,
                catalog,
                modules,
                parser=parser,
                declared=declared,
                skip=spans,
            )
            walker.translation_unit(root, captures)
            sites = walker.sites
            if spans is not None:
                copy_sites: list[list[UsageSite]] = []
                for copy in copies:
                    copy_captures = matches(
                        self.queries[parsed.grammar], copy.tree.root_node
                    )
                    walker = Walker(
                        file,
                        copy,
                        catalog,
                        modules,
                        parser=parser,
                        declared=declared,
                        only=spans,
                    )
                    walker.translation_unit(copy.tree.root_node, copy_captures)
                    copy_sites.append(walker.sites)
                regions = [
                    _span(Location.from_node(file, parsed.data, part))
                    for part in parts.values()
                ]
                sites = _merge(sites, regions, copy_sites)
        return FileScan(sites, {file.path: digest, **headers})

    def definitions(
        self, path: Path, root: Path, grammar: str | None = None
    ) -> list[Definition]:
        """What header files declare (see `Definitions`)."""
        if not path.suffix.lower().startswith(".h"):
            return []
        data, tree, grammar = self.parse(path, grammar)
        module = header_module(path, root)
        definitions = Definitions(data, module, cpp=grammar == "cpp")
        return definitions.translation_unit(tree.root_node)

    def reexports(
        self, path: Path, root: Path, grammar: str | None = None
    ) -> tuple[str, list[str]] | None:
        """
        A header's module and its includes: a local include that names a
        header under `root` by that header's module, others as written.
        """
        if not path.suffix.lower().startswith(".h"):
            return None
        data, tree, grammar = self.parse(path, grammar)
        query = self.queries[grammar]
        names: list[str] = []
        resolved_root = root.resolve()
        for include in self._includes(data, matches(query, tree.root_node)):
            header = (path.parent / include.name).resolve()
            if (
                not include.system
                and header.is_file()
                and header.is_relative_to(resolved_root)
            ):
                names.append(header_module(header, resolved_root))
            else:
                names.append(include.name)
        return header_module(path, root), names

    def resolve_type(
        self, name: str, owner: str, types: Mapping[str, str]
    ) -> TypeRef | None:
        """
        C++ lookup of a type named in `owner`'s declaration: for owner
        `A::B::f`, `A::B::name`, then `A::name`, then `name` (a leading `::`
        names only the global namespace).
        """
        if name.startswith("::"):
            candidates = [name[2:]]
        else:
            scopes = owner.split("::")[:-1]
            candidates = [
                "::".join([*scopes[:length], name])
                for length in range(len(scopes), -1, -1)
            ]
        for candidate in candidates:
            if candidate in types:
                return TypeRef(types[candidate], candidate)
        return None

    def module_files(self, root: Path, module: str) -> list[Path]:
        """The header `module` (e.g. `openssl/evp.h`) under `root`, if it exists."""
        path = root / module
        return [path] if path.is_file() else []

    def _includes(self, data: bytes, captures: list[Captures]) -> list[Include]:
        includes: list[Include] = []
        for capture in captures:
            if "import.path" in capture:
                node = capture["import.path"][0]
                name = node_text(data, node).strip('<>"')
                includes.append(Include(name, node.type == "system_lib_string"))
            elif "import.module" in capture:
                # `@import Security;` is `#import <Security/Security.h>`.
                node = capture["import.module"][0]
                framework = node.child_by_field_name("path")
                if framework is not None:
                    name = node_text(data, framework)
                    includes.append(Include(f"{name}/{name}.h", True))
        return includes

    def _header_includes(
        self, header: Path, grammar: str | None
    ) -> tuple[str, list[Include]] | None:
        """
        Returns the digest and direct includes of `header`, read with
        `grammar` (by default the one its name chooses), or None if it
        cannot be read.
        """
        grammar = grammar or self.grammar_of(header)
        key = header, grammar
        if key not in self._direct:
            try:
                data, tree, grammar = self.parse(header, grammar)
            except OSError:
                logger.warning(f"cannot read '{header}'")
                self._direct[key] = None
            else:
                query = self.queries[grammar]
                includes = self._includes(data, matches(query, tree.root_node))
                self._direct[key] = self.digest(data), includes
        return self._direct[key]

    def _transitive_includes(
        self, path: Path, includes: list[Include], grammar: str | None
    ) -> tuple[frozenset[str], dict[Path, str | None]]:
        """
        Returns the names of all headers included by `path`, whose direct
        includes are `includes`, reading headers with `grammar` (by default
        the one each header's name chooses), and the local header paths the result
        depends on: the headers that were read, with the digests of the
        contents that were used, and the paths looked up for unresolved
        local includes, with None. Local (`"..."`) includes are followed
        relative to the including file; system (`<...>`) includes are not. A
        local header that does not exist or cannot be read is unresolved: its
        name is kept, but it is not followed. Each header is visited once,
        which breaks include cycles.
        """
        names: set[str] = set()
        headers: dict[Path, str | None] = {}
        pending = [(path.parent, includes)]
        while pending:
            directory, current = pending.pop()
            for include in current:
                names.add(include.name)
                if include.system:
                    continue
                header = (directory / include.name).resolve()
                if header == path or header in headers:
                    continue
                read = (
                    self._header_includes(header, grammar) if header.is_file() else None
                )
                if read is None:
                    headers[header] = None
                    continue
                headers[header], header_includes = read
                pending.append((header.parent, header_includes))
        return frozenset(names), headers


Point = tuple[int, int]


def _span(location: Location) -> tuple[Point, Point]:
    """The lines and columns where `location` starts and ends."""
    return (
        (location.start_line, location.start_column),
        (location.end_line, location.end_column),
    )


def _record_site(
    site: UsageSite, merged: list[UsageSite], index: dict[UsageSite, int]
) -> int:
    # A null in one branch must neither duplicate a call nor hide a key
    # supplied in another branch. Keep only the nulls all copies share.
    key = dataclasses.replace(site, null_arguments=()) if site.null_arguments else site
    if key not in index:
        index[key] = len(merged)
        merged.append(site)
    else:
        previous = merged[index[key]]
        common = tuple(i for i in previous.null_arguments if i in site.null_arguments)
        if common != previous.null_arguments:
            merged[index[key]] = dataclasses.replace(previous, null_arguments=common)
    return index[key]


def _merge(
    original: list[UsageSite],
    regions: list[tuple[Point, Point]],
    copies: list[list[UsageSite]],
) -> list[UsageSite]:
    """
    The sites of a file whose `regions` copies that keep one branch of each
    `#if` (see `variants`) parse differently, because `#if` branches split
    statements: outside them, the sites of the file as parsed (`original`);
    inside them, those of the copies, each site once, and the original sites
    that no copy has at that place, which keeps code in every branch.
    """

    def inside(site: UsageSite) -> bool:
        location = site.location
        point = (location.start_line, location.start_column)
        return any(start <= point < end for start, end in regions)

    def place(site: UsageSite) -> tuple[Location, str]:
        return site.location, site.target.name

    merged: list[UsageSite] = []
    index: dict[UsageSite, int] = {}
    # The merged site of each original site outside the regions, by place.
    outside: dict[tuple[Location, str], int] = {}

    def add(
        sites: list[UsageSite], number: int, done: dict[int, int | None]
    ) -> int | None:
        """
        Adds site `number` of `sites`, and the sites it refers to, unless
        the same site is there already; returns its merged number, or None
        for a site that refers back to itself.
        """
        if number in done:
            return done[number]
        site = sites[number]
        if sites is not original and not inside(site) and place(site) in outside:
            done[number] = outside[place(site)]
            return done[number]
        done[number] = None

        def value(argument: Argument | None) -> Argument | None:
            if isinstance(argument, SiteValue):
                found = add(sites, argument.site, done)
                return None if found is None else SiteValue(found)
            if isinstance(argument, ObjectValue):
                return ObjectValue(
                    tuple((name, value(inner)) for name, inner in argument.properties)
                )
            if isinstance(argument, ArrayValue):
                return ArrayValue(tuple(value(item) for item in argument.items))
            return argument

        def site_value(argument: SiteValue | None) -> SiteValue | None:
            found = value(argument)
            return found if isinstance(found, SiteValue) else None

        renumbered = dataclasses.replace(
            site,
            arguments=tuple(value(a) for a in site.arguments),
            receiver=site_value(site.receiver),
            type_arguments=tuple(site_value(t) for t in site.type_arguments),
        )
        done[number] = _record_site(renumbered, merged, index)
        return done[number]

    from_original: dict[int, int | None] = {}
    for number, site in enumerate(original):
        if not inside(site):
            found = add(original, number, from_original)
            if found is not None:
                outside[place(site)] = found
    covered: set[tuple[Location, str]] = set()
    for copy in copies:
        done: dict[int, int | None] = {}
        for number, site in enumerate(copy):
            if inside(site):
                add(copy, number, done)
                covered.add(place(site))
    for number, site in enumerate(original):
        if inside(site) and place(site) not in covered:
            add(original, number, from_original)
    return merged
