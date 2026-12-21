from __future__ import annotations

import dataclasses
import fnmatch
import os
import re
import subprocess
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from loguru import logger

from .catalog import ModuleEntry, dump_catalog
from .model import Definition, TypeRef
from .plugin import LanguagePlugin
from .scanner import Scanner


@dataclass(frozen=True)
class BuildResult:
    """A catalog in JSON, and the files and directories that could not be read."""

    catalog: str
    unreadable: list[Path]


class AmbiguousCaseError(Exception):
    """
    Two strings a function's overloads declare a parameter to take are the
    same when case is ignored, but give different result types.
    """

    def __init__(self, owner: str, first: str, second: str) -> None:
        super().__init__(
            f"'{owner}' returns different types for '{first}' and "
            f"'{second}', which differ only in case"
        )
        self.owner = owner
        self.first = first
        self.second = second


def join_module(prefix: str, module: str) -> str:
    """Joins `prefix` and `module` with one slash, or none if either is empty."""
    return "/".join(part for part in (prefix.rstrip("/"), module) if part)


def library_commit(root: Path) -> str | None:
    """
    The commit checked out in the Git repository that contains `root`, or
    None if there is none (no repository, no commit or no Git).
    """
    directory = root if root.is_dir() else root.parent
    # Variables such as GIT_DIR would name another repository than root's.
    environment = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    environment["GIT_TERMINAL_PROMPT"] = "0"
    try:
        result = subprocess.run(
            ["git", "-C", str(directory), "rev-parse", "--verify", "-q", "HEAD"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            env=environment,
        )
    except OSError:
        return None
    if result.returncode != 0:
        return None
    try:
        return result.stdout.decode("ascii").strip()
    except UnicodeDecodeError:
        return None


def build_catalog(
    plugin: LanguagePlugin,
    root: Path,
    library: str,
    version: str,
    prefix: str = "",
    excludes: Sequence[str] = (),
    type_roots: Sequence[Path] = (),
    fields: Sequence[str] = (),
    grammar: str | None = None,
    constants: Sequence[str] = (),
    private: Sequence[str] = (),
) -> BuildResult:
    """
    Builds a catalog of the symbols of the library source under `root`, with
    their type information, in version `version` of the library. Every
    module records the version and, if `root` is in a Git checkout, its
    commit. `prefix` is joined to every module name with a
    slash, e.g. a Go module path. Paths matching the plugin's
    `library_excludes` or `excludes` are skipped. Besides the files of the
    plugin's extensions, files whose names match its `build_files` are
    read. Files that cannot be read are logged, skipped and listed in the
    result.

    Members that the library's types inherit are copied onto them: from
    the library's own types (e.g. `hash.Hash.Sum`, inherited by
    `hash.Hash32`), so that each copy can be classified on its own, and
    from types defined under `type_roots` (e.g. `io.Writer.Write`, inherited
    by `hash.Hash`), since no catalog describes the type sources.
    Fields of struct types are listed as symbols only if `<module>.<name>`
    matches one of the `fields` patterns; the others keep their type, so
    that plugins can follow them, but are not reported. A pattern that
    matches no field is logged as a warning. Constants that are object-like
    macros or enum values (C and C++) are listed only if `<module>.<name>`
    matches one of the `constants` patterns, as are aliases of constants; a
    pattern that matches none is logged as a warning.

    `grammar` parses every file with that grammar of the plugin instead of
    the one its extension selects. An alias (an object-like macro defined as
    another name) is listed only if the library lists the name it stands
    for. References a plugin writes without a module (C and C++ name types,
    not files) are resolved by the plugin against the library's types.

    A definition that re-exports another is resolved to it: each definition
    is listed once per name it is exported under, in the module with the
    shortest path that exports it, whose `paths` then include the other
    modules. Private definitions are listed only where a public module
    re-exports them, as types that listed definitions return, or if
    `<module>.<name>` matches one of the `private` patterns (a pattern that
    matches none is logged as a warning); members of private base types are
    copied onto the library's types. Definitions of the same name in one
    module (overloads, version branches) are merged: a result type that
    they disagree on becomes their nearest common base type, or unknown.

    A definition named `*` re-exports every top-level name of a module. A
    method that returns `this` returns its owner, and the copy a subtype
    inherits returns the subtype. Strings that overloads declare a
    parameter to take give result types by argument value (`argument_returns`),
    unless two overloads give a string different results; these strings
    always match without regard to case and are written in lower case, so
    two strings that differ only in case and give different results raise
    `AmbiguousCaseError`. A position at which every overload accepts
    objects of one type only, a type the library exports or one of another
    library (as results), is that callable's `parameter_types` entry.
    """
    unreadable: list[Path] = []

    def on_error(path: Path, error: OSError) -> None:
        logger.warning(f"cannot read '{path}'")
        unreadable.append(path)

    def definitions(path: Path, definitions_root: Path) -> list[Definition]:
        logger.info(f"parsing '{path}'")
        try:
            return plugin.definitions(path, definitions_root, grammar)
        except OSError as e:
            on_error(path, e)
            return []

    scanner = Scanner(
        [plugin],
        {},
        [*plugin.library_excludes, *excludes],
        default_plugin=plugin,
        build_files=True,
    )
    found: list[Definition] = []
    includes: dict[str, list[str]] = {}
    for library_root, path, _ in scanner.walk([root], on_error):
        found.extend(definitions(path, library_root))
        try:
            reexport = plugin.reexports(path, library_root, grammar)
        except OSError:
            continue  # definitions() listed the file as unreadable
        if reexport is not None:
            includes.setdefault(reexport[0], []).extend(reexport[1])
    unmatched_constants = dict.fromkeys(constants)

    def selected(d: Definition) -> bool:
        name = f"{join_module(prefix, d.module)}.{d.name}"
        matching = [p for p in constants if fnmatch.fnmatchcase(name, p)]
        for pattern in matching:
            unmatched_constants.pop(pattern, None)
        return bool(matching)

    found = _resolve_names(plugin, _alias_values(_keep_aliases(found, selected)))
    for pattern in unmatched_constants:
        logger.warning(f"no constant matches '{pattern}'")
    own = {definition.module for definition in found}

    def qualify(ref: TypeRef) -> TypeRef:
        # Plugins name the library's own modules without the prefix.
        if ref.module in own:
            return TypeRef(join_module(prefix, ref.module), ref.name)
        return ref

    library_definitions = [
        _this_result(
            dataclasses.replace(
                d,
                module=join_module(prefix, d.module),
                bases=tuple(map(qualify, d.bases)),
                returns=tuple(r and qualify(r) for r in d.returns),
                value_type=d.value_type and qualify(d.value_type),
                defined_from=d.defined_from and qualify(d.defined_from),
                reexport_of=d.reexport_of and qualify(d.reexport_of),
                literal_parameters=tuple(
                    (p, v, r and qualify(r)) for p, v, r in d.literal_parameters
                ),
                parameter_types=tuple(
                    None if t is None else frozenset(map(qualify, t))
                    for t in d.parameter_types
                ),
            ),
            plugin.separator,
        )
        for d in found
    ]
    library_definitions = _expand_stars(library_definitions, plugin.separator)
    sources = _TypeSources(plugin, type_roots, definitions)
    unmatched_private = dict.fromkeys(private)

    def chosen(d: Definition) -> bool:
        name = f"{d.module}.{d.name}"
        matching = [p for p in private if fnmatch.fnmatchcase(name, p)]
        for pattern in matching:
            unmatched_private.pop(pattern, None)
        return bool(matching)

    resolved = _resolve_reexports(library_definitions, sources, chosen)
    library_definitions = resolved.definitions
    for pattern in unmatched_private:
        logger.warning(f"no private name matches '{pattern}'")
    library_types = {
        TypeRef(d.module, d.name): d for d in library_definitions if d.is_type
    }
    library_modules = {d.module for d in library_definitions}

    def lookup(ref: TypeRef) -> Definition | None:
        if ref.module in library_modules:
            return library_types.get(ref)
        source = sources.type(ref) if sources.roots else None
        return source and source[0]

    library_definitions = [_resolve_defined(d, lookup) for d in library_definitions]
    library_definitions = _inherit(library_definitions, sources, resolved.hidden)
    declared = {TypeRef(d.module, d.name) for d in library_definitions if d.is_type}
    modules_built = {d.module for d in library_definitions}

    def known(ref: TypeRef | None) -> TypeRef | None:
        # A reference into the library to a type it does not export (an
        # unexported or built-in type, such as `error`) is unknown.
        if ref is None or (ref.module in modules_built and ref not in declared):
            return None
        return ref

    including = {
        join_module(prefix, module): [join_module(prefix, m) for m in names]
        for module, names in _including(includes).items()
    }
    commit = library_commit(root)
    modules: dict[str, ModuleEntry] = {}
    unmatched = dict.fromkeys(fields)
    for d in library_definitions:
        entry = modules.get(d.module)
        if entry is None:
            entry = modules[d.module] = ModuleEntry(version=version, symbols=[])
            if commit is not None:
                entry["commit"] = commit
            paths = {*including.get(d.module, []), *resolved.paths.get(d.module, ())}
            if len(paths | {d.module}) > 1:
                entry["paths"] = sorted(paths | {d.module})
        listed = not d.is_field
        if matching := [
            pattern
            for pattern in fields
            if d.is_field and fnmatch.fnmatchcase(f"{d.module}.{d.name}", pattern)
        ]:
            listed = True
            for pattern in matching:
                unmatched.pop(pattern, None)
        if listed:
            entry["symbols"].append(d.name)
        if listed and d.value is not None:
            entry.setdefault("values", {})[d.name] = d.value
        if listed and d.varargs is not None:
            entry.setdefault("varargs", {})[d.name] = d.varargs
        if d.is_type:
            entry.setdefault("types", {})[d.name] = [
                base for base in d.bases if known(base)
            ]
        returns = [known(result) for result in d.returns]
        if any(returns):
            entry.setdefault("returns", {})[d.name] = returns
        if (value_type := known(d.value_type)) or (listed and d.is_field):
            entry.setdefault("fields", {})[d.name] = value_type
        parameters = [name for name in d.parameters if name != "*"]
        if parameters and not d.is_field:
            entry.setdefault("parameters", {})[d.name] = parameters
        if d.named_type is not None:
            entry.setdefault("argument_returns", {})[d.name] = {
                "argument": d.named_type,
                "named_type": True,
            }
        elif by_string := _string_results(
            d.literal_parameters, known, returns, f"{d.module}.{d.name}"
        ):
            position, strings = by_string
            entry.setdefault("argument_returns", {})[d.name] = {
                "argument": position,
                "strings": {value: [result] for value, result in strings.items()},
            }
        parameter_types = {
            position: next(iter(types))
            for position, types in enumerate(d.parameter_types, 1)
            if types is not None and len(types) == 1 and known(next(iter(types)))
        }
        if parameter_types and not d.is_field:
            entry.setdefault("parameter_types", {})[d.name] = parameter_types
    for pattern in unmatched:
        logger.warning(f"no field matches '{pattern}'")
    return BuildResult(dump_catalog(library, modules), unreadable)


def _this_result(definition: Definition, separator: str) -> Definition:
    """A method that returns `this` returns its owner."""
    owner = definition.name.rpartition(separator)[0]
    if not definition.returns_this or not owner:
        return definition
    return dataclasses.replace(definition, returns=(TypeRef(definition.module, owner),))


def _expand_stars(definitions: list[Definition], separator: str) -> list[Definition]:
    """
    Replaces each re-export of every name of a module (a definition named
    `*`, as TypeScript's `export * from "m"`) by a re-export of each of that
    module's top-level names, its own and those it re-exports, apart from
    names the re-exporting module declares itself. Members follow their
    owners. A module that the library does not define gives no names.
    """
    names: dict[str, set[str]] = {}
    stars: dict[str, list[Definition]] = {}
    kept: list[Definition] = []
    for d in definitions:
        if d.name == "*" and d.reexport_of is not None:
            stars.setdefault(d.module, []).append(d)
            continue
        kept.append(d)
        if separator not in d.name:
            names.setdefault(d.module, set()).add(d.name)

    def exported(module: str, seen: frozenset[str]) -> set[str]:
        found = set(names.get(module, ()))
        for star in stars.get(module, []):
            assert star.reexport_of is not None
            source = star.reexport_of.module
            if source not in seen:
                found |= exported(source, seen | {source})
        return found

    for module, reexports in stars.items():
        own = names.get(module, set())
        added: set[str] = set()
        for star in reexports:
            assert star.reexport_of is not None
            source = star.reexport_of.module
            for name in sorted(exported(source, frozenset({module, source}))):
                if name in own or name in added:
                    continue
                added.add(name)
                kept.append(
                    Definition(
                        module,
                        name,
                        reexport_of=TypeRef(source, name),
                        private=star.private,
                    )
                )
    return kept


def _string_results(
    literal_parameters: Sequence[tuple[int, str, TypeRef | None]],
    known: Callable[[TypeRef | None], TypeRef | None],
    returns: Sequence[TypeRef | None],
    owner: str,
) -> tuple[int, dict[str, TypeRef]] | None:
    """
    The result types of a function by the string passed at one position,
    read without regard to case: that of most overloads with strings, the
    first if they tie. Strings whose result is unknown, or the function's
    result anyway, are left out. Raises `AmbiguousCaseError` if two strings
    that differ only in case give different results.
    """
    if not literal_parameters:
        return None
    counts: dict[int, int] = {}
    for position, _, _ in literal_parameters:
        counts[position] = counts.get(position, 0) + 1
    position = max(sorted(counts), key=lambda p: counts[p])
    strings: dict[str, TypeRef] = {}
    originals: dict[str, str] = {}
    for p, value, result in literal_parameters:
        listed = known(result)
        if p != position or listed is None or list(returns) == [listed]:
            continue
        key = value.lower()
        if key in strings and strings[key] != listed:
            raise AmbiguousCaseError(owner, originals[key], value)
        strings[key] = listed
        originals[key] = value
    return (position, dict(sorted(strings.items()))) if strings else None


def _including(includes: dict[str, list[str]]) -> dict[str, list[str]]:
    """
    Returns, for each module of `includes` (a module's direct includes),
    the sorted modules whose code sees its symbols: itself and every module
    that includes it, directly or through other modules. Includes of names
    that are not modules are ignored.
    """
    included_by: dict[str, set[str]] = {module: set() for module in includes}
    for module, names in includes.items():
        for name in names:
            if name in included_by:
                included_by[name].add(module)
    result: dict[str, list[str]] = {}
    for module in includes:
        seen = {module}
        pending = [module]
        while pending:
            for includer in included_by[pending.pop()]:
                if includer not in seen:
                    seen.add(includer)
                    pending.append(includer)
        result[module] = sorted(seen)
    return result


def _constants(definitions: list[Definition]) -> set[str]:
    """
    The names of the constants among `definitions`: literals, aliases of
    constants, and expressions whose names are all constants, resolved
    until nothing changes. Names that only name each other are none.
    """
    constants = {d.name for d in definitions if d.is_constant and not d.constant_of}
    pending = [d for d in definitions if d.alias_of is not None or d.constant_of]
    changed = True
    while changed:
        changed = False
        for d in pending:
            if d.name in constants:
                continue
            names = d.constant_of or (d.alias_of,)
            if all(name in constants for name in names):
                constants.add(d.name)
                changed = True
    return constants


def _keep_aliases(
    definitions: list[Definition], selected: Callable[[Definition], bool]
) -> list[Definition]:
    """
    Drops the constants that are not `selected` or that name a name that is
    no constant of the library (`#define C4 (C3 | X)`), and the aliases
    whose name does not stand for one of the library's other symbols,
    directly or through other aliases, unless they stand for a constant and
    are `selected` themselves.
    """
    constants = _constants(definitions)
    kept = [
        d
        for d in definitions
        if not d.is_constant or (d.name in constants and selected(d))
    ]
    names = {d.name for d in kept if not d.is_field and d.alias_of is None}
    aliases = [d for d in definitions if d.alias_of is not None]
    changed = True
    while changed:
        changed = False
        for alias in aliases:
            if alias.name in names:
                continue
            # Selecting is evaluated for every alias of a constant, so that
            # a pattern naming one counts as matched.
            named = alias.alias_of in constants and selected(alias)
            if alias.alias_of in names or named:
                names.add(alias.name)
                changed = True
    return [d for d in kept if d.alias_of is None or d.name in names]


def _alias_values(definitions: list[Definition]) -> list[Definition]:
    """
    Gives an alias of a listed constant that has a value the same value,
    also through other aliases: `#define NCRYPT_SHA1_ALGORITHM
    BCRYPT_SHA1_ALGORITHM` has the value `SHA1`. A name has a value only if
    all its definitions give the same one.
    """
    names: dict[str, list[Definition]] = {}
    for d in definitions:
        if d.is_constant or d.alias_of is not None:
            names.setdefault(d.name, []).append(d)
    values: dict[str, str | int] = {}
    changed = True
    while changed:
        changed = False
        for name, group in names.items():
            if name in values:
                continue
            found = {
                d.value if d.alias_of is None else values.get(d.alias_of) for d in group
            }
            if len(found) == 1 and (value := found.pop()) is not None:
                values[name] = value
                changed = True
    return [
        dataclasses.replace(d, value=values.get(d.name)) if d.alias_of else d
        for d in definitions
    ]


def _resolve_names(
    plugin: LanguagePlugin, definitions: list[Definition]
) -> list[Definition]:
    """
    Resolves the type references written without a module with the
    plugin's `resolve_type`, against the library's types; references that
    do not resolve become None (a base that does not resolve is dropped).
    Where two modules declare a type of the same name, the first module in
    sorted order wins.
    """
    types: dict[str, str] = {}
    for d in sorted(definitions, key=lambda d: d.module):
        if d.is_type:
            types.setdefault(d.name, d.module)

    def resolve(ref: TypeRef | None, owner: str) -> TypeRef | None:
        if ref is None or ref.module:
            return ref
        return plugin.resolve_type(ref.name, owner, types)

    return [
        dataclasses.replace(
            d,
            bases=tuple(b for b in (resolve(b, d.name) for b in d.bases) if b),
            returns=tuple(resolve(r, d.name) for r in d.returns),
            value_type=resolve(d.value_type, d.name),
        )
        for d in definitions
    ]


class _TypeSources:
    """The definitions of modules under the type roots, read on demand."""

    def __init__(
        self,
        plugin: LanguagePlugin,
        roots: Sequence[Path],
        read: Callable[[Path, Path], list[Definition]],
    ) -> None:
        self._plugin = plugin
        self.separator = plugin.separator
        self.roots = roots
        self._read = read
        self._modules: dict[str, list[Definition]] = {}

    def module(self, module: str) -> list[Definition]:
        if module not in self._modules:
            found = [
                definition
                for root in self.roots
                for path in self._plugin.module_files(root, module)
                for definition in self._read(path, root)
            ]
            types = {d.name for d in found if d.is_type}

            def known(ref: TypeRef | None) -> TypeRef | None:
                if ref is None or (ref.module == module and ref.name not in types):
                    return None
                return ref

            own = {d.name: d for d in found if d.is_type}

            def lookup(ref: TypeRef) -> Definition | None:
                if ref.module == module:
                    return own.get(ref.name)
                source = self.type(ref)
                return source and source[0]

            self._modules[module] = [
                dataclasses.replace(
                    _resolve_defined(d, lookup),
                    returns=tuple(map(known, d.returns)),
                    value_type=known(d.value_type),
                )
                for d in found
            ]
        return self._modules[module]

    def type(
        self, ref: TypeRef, seen: frozenset[TypeRef] = frozenset()
    ) -> tuple[Definition, list[Definition]] | None:
        """
        The type `ref` and its members, if a type root defines it, through
        re-exports. A type declared several times (a class and an interface
        of the same name) has the bases of all its declarations.
        """
        if ref in seen:
            return None
        seen |= {ref}
        definitions = self.module(ref.module)
        declared = [d for d in definitions if d.is_type and d.name == ref.name]
        if declared:
            prefix = f"{ref.name}{self.separator}"
            members = [d for d in definitions if d.name.startswith(prefix)]
            bases = tuple(dict.fromkeys(b for d in declared for b in d.bases))
            return dataclasses.replace(declared[0], bases=bases), members
        for d in definitions:
            target = d.reexport_of
            if target is None:
                continue
            if d.name == ref.name:
                return self.type(target, seen)
            if d.name == "*" and target.name == "*":
                found = self.type(TypeRef(target.module, ref.name), seen)
                if found is not None:
                    return found
        return None


def _resolve_defined(
    definition: Definition,
    lookup: Callable[[TypeRef], Definition | None],
    seen: frozenset[TypeRef] = frozenset(),
) -> Definition:
    """
    Resolves the type that `definition` is defined from into its bases: that
    type if it is an interface, and otherwise the bases it has, or none if
    it is unknown. `defined_from` is left naming the type whose fields
    `definition` has, the first one along the chain that is not defined from
    another.
    """
    ref = definition.defined_from
    if ref is None:
        return definition
    seen = seen | {TypeRef(definition.module, definition.name)}
    source = lookup(ref) if ref not in seen else None
    if source is None:
        return dataclasses.replace(definition, defined_from=None)
    source = _resolve_defined(source, lookup, seen)
    if source.is_interface:
        return dataclasses.replace(
            definition, bases=(ref,), is_interface=True, defined_from=None
        )
    return dataclasses.replace(
        definition, bases=source.bases, defined_from=source.defined_from or ref
    )


def _inherit(
    definitions: list[Definition],
    sources: _TypeSources,
    hidden: Mapping[TypeRef, tuple[Definition, list[Definition]]],
) -> list[Definition]:
    """
    Copies the members that types inherit onto the types, nearest base
    first, unless a type has a member of that name already: the fields of
    the type a type is defined from, and the members of bases from the
    library's own types, whose bases stay, and from type sources and the
    library's `hidden` types (private, not listed), whose bases are
    dropped. Copies let a classification say what an inherited member does
    on each type, e.g. that `hash.Hash32.Write` feeds a checksum rather than
    a cryptographic hash.
    """
    names = {(d.module, d.name) for d in definitions}
    modules = {d.module for d in definitions}
    library_types: dict[TypeRef, tuple[Definition, list[Definition]]] = {}
    for d in definitions:
        if d.is_type:
            library_types[TypeRef(d.module, d.name)] = (d, [])
    for d in definitions:
        owner, _, rest = d.name.rpartition(sources.separator)
        if rest and (found := library_types.get(TypeRef(d.module, owner))):
            found[1].append(d)
    result: list[Definition] = []

    def find(ref: TypeRef) -> tuple[Definition, list[Definition]] | None:
        if ref in hidden:
            return hidden[ref]
        if ref.module in modules:
            return library_types.get(ref)
        return sources.type(ref) if sources.roots else None

    def copy(into: Definition, owner: Definition, members: list[Definition]) -> None:
        for member in members:
            name = f"{into.name}{member.name[len(owner.name) :]}"
            if (into.module, name) not in names:
                names.add((into.module, name))
                copied = dataclasses.replace(
                    member, module=into.module, name=name, private=False
                )
                if member.returns_this:
                    # `this` is the subtype the member is called on.
                    copied = dataclasses.replace(
                        copied, returns=(TypeRef(into.module, into.name),)
                    )
                result.append(copied)

    for d in definitions:
        if not d.is_type:
            result.append(d)
            continue
        if d.defined_from and (source := find(d.defined_from)):
            fields = [member for member in source[1] if member.is_field]
            copy(d, source[0], fields)
        kept: list[TypeRef] = []
        queue = deque(d.bases)
        seen: set[TypeRef] = {TypeRef(d.module, d.name)}
        while queue:
            base = queue.popleft()
            if base in seen:
                continue
            seen.add(base)
            source = find(base)
            listed = base.module in modules and base not in hidden
            if base in d.bases and (listed or source is None):
                kept.append(base)
            if source is None:
                continue
            source_type, members = source
            copy(d, source_type, members)
            queue.extend(source_type.bases)
        result.append(dataclasses.replace(d, bases=tuple(kept)))
    return result


Key = tuple[str, str]


@dataclass(frozen=True)
class _Resolved:
    """
    The definitions to list, the library's types that are not listed (with
    their members) for copying inherited members, and the other modules
    whose names each module re-exports.
    """

    definitions: list[Definition]
    hidden: dict[TypeRef, tuple[Definition, list[Definition]]]
    paths: dict[str, set[str]]


def _segments(module: str) -> int:
    return len(re.split(r"[./]", module))


def _resolve_reexports(
    definitions: list[Definition],
    sources: _TypeSources,
    chosen: Callable[[Definition], bool],
) -> _Resolved:
    """
    Resolves re-exports, merges definitions of the same name in a module and
    decides where each definition is listed (see `build_catalog`). Type
    references are rewritten to where the types are listed, and to unknown
    for private types that are not listed.
    """
    separator = sources.separator
    originals: dict[Key, list[Definition]] = {}
    reexports: dict[Key, Definition] = {}
    for d in definitions:
        if d.reexport_of is not None:
            reexports.setdefault((d.module, d.name), d)
        else:
            originals.setdefault((d.module, d.name), []).append(d)
    # Definitions from type sources that the library re-exports.
    external: set[Key] = set()

    def materialise(module: str, name: str) -> None:
        for d in sources.module(module):
            if d.reexport_of is None and (
                d.name == name or d.name.startswith(f"{name}{separator}")
            ):
                key = (d.module, d.name)
                if key not in originals:
                    originals[key] = [d]
                    external.add(key)

    def find(
        ref: TypeRef, from_sources: bool, seen: frozenset[Key] = frozenset()
    ) -> Key | None:
        """The original definition that `ref` names, through re-exports."""
        key = (ref.module, ref.name)
        if key in seen:
            return None
        seen |= {key}
        if key in originals:
            return key
        if key in reexports and (target := reexports[key].reexport_of):
            return find(target, from_sources, seen)
        if from_sources and sources.roots:
            for d in sources.module(ref.module):
                if d.name != ref.name:
                    continue
                if d.reexport_of is not None:
                    return find(d.reexport_of, from_sources, seen)
                materialise(ref.module, ref.name)
                return key
        # `m.Owner.name`, written as a module path: a member of a type.
        owner_module, _, owner = ref.module.rpartition(".")
        if owner_module:
            found = find(TypeRef(owner_module, owner), from_sources, seen)
            if found is not None:
                member = (found[0], f"{found[1]}{separator}{ref.name}")
                if member in originals:
                    return member
        return None

    targets: dict[Key, Key] = {}
    for key, d in reexports.items():
        if d.reexport_of is not None and (not d.private or chosen(d)):
            if (target := find(d.reexport_of, True)) is not None:
                targets[key] = target

    def original(ref: TypeRef) -> TypeRef:
        found = find(ref, False)
        return ref if found is None else TypeRef(*found)

    def owner_of(key: Key) -> Key | None:
        owner = key[1].rpartition(separator)[0]
        return (key[0], owner) if owner and (key[0], owner) in originals else None

    pointed = {
        key: [
            dataclasses.replace(
                d,
                bases=tuple(map(original, d.bases)),
                returns=tuple(r and original(r) for r in d.returns),
                value_type=d.value_type and original(d.value_type),
                defined_from=d.defined_from and original(d.defined_from),
                literal_parameters=tuple(
                    (p, v, r and original(r)) for p, v, r in d.literal_parameters
                ),
                parameter_types=tuple(
                    None if t is None else frozenset(map(original, t))
                    for t in d.parameter_types
                ),
            )
            for d in group
        ]
        for key, group in originals.items()
    }

    def ancestors(ref: TypeRef) -> list[TypeRef]:
        found: list[TypeRef] = []
        queue = deque([ref])
        while queue:
            current = queue.popleft()
            if current in found:
                continue
            found.append(current)
            group = pointed.get((current.module, current.name))
            if group:
                queue.extend(group[0].bases)
            elif sources.roots and (source := sources.type(current)):
                queue.extend(source[0].bases)
        return found

    merged = {key: _merge(group, ancestors) for key, group in pointed.items()}
    members: dict[Key, list[Key]] = {}
    for key in merged:
        if (owner := owner_of(key)) is not None:
            members.setdefault(owner, []).append(key)
    # Where each top-level definition is exported: its own module and name,
    # unless it is private or from a type source, and every re-export.
    locations: dict[Key, list[Key]] = {}
    for key, d in merged.items():
        if owner_of(key) is None and key not in external:
            if not d.private or chosen(d):
                locations.setdefault(key, []).append(key)
    for key, target in targets.items():
        locations.setdefault(target, []).append(key)
    listed: dict[Key, Key] = {}
    paths: dict[str, set[str]] = {}
    for target, keys in locations.items():
        by_name: dict[str, list[str]] = {}
        for module, name in keys:
            by_name.setdefault(name, []).append(module)
        for name, modules in by_name.items():
            canonical = min(modules, key=lambda m: (_segments(m), m))
            listed.setdefault((canonical, name), target)
            others = {m for m in modules if m != canonical}
            paths.setdefault(canonical, set()).update(others)

    def referenced(key: Key) -> list[Key]:
        """The types that a definition and its members return or hold."""
        found: list[Key] = []
        for current in [key, *_all_members(key, members)]:
            d = merged[current]
            for ref in (*d.returns, d.value_type):
                if ref is not None:
                    found.append((ref.module, ref.name))
        return found

    # Private types that listed definitions return or hold are listed too,
    # at their own module, so that their members can be followed.
    reached = set(listed.values())
    pending = list(reached)
    while pending:
        for ref in referenced(pending.pop()):
            if (
                ref in merged
                and merged[ref].is_type
                and ref not in reached
                and owner_of(ref) is None
                and ref not in external
            ):
                listed[ref] = ref
                reached.add(ref)
                pending.append(ref)

    def relocated(member: Key, target: Key, location: Key) -> Key:
        return (location[0], f"{location[1]}{member[1][len(target[1]) :]}")

    # Where each listed definition is, its members included.
    location_of: dict[Key, Key] = {}
    for location, target in listed.items():
        for current in [target, *_all_members(target, members)]:
            place = relocated(current, target, location)
            if current not in location_of or location[1] == target[1]:
                location_of[current] = place

    def rewrite(ref: TypeRef | None, base: bool = False) -> TypeRef | None:
        if ref is None:
            return None
        key = (ref.module, ref.name)
        if key in location_of:
            return TypeRef(*location_of[key])
        # A library type that is not listed: values of it have no known
        # type, but types based on it get its members.
        return ref if base or key not in merged else None

    def rewrite_types(types: frozenset[TypeRef] | None) -> frozenset[TypeRef] | None:
        """The types a parameter takes: unknown if one of them is not listed."""
        if types is None:
            return None
        found = [rewrite(t) for t in types]
        return None if None in found else frozenset(filter(None, found))

    def rewritten(d: Definition, module: str, name: str) -> Definition:
        return dataclasses.replace(
            d,
            module=module,
            name=name,
            bases=tuple(b for b in (rewrite(b, True) for b in d.bases) if b),
            returns=tuple(map(rewrite, d.returns)),
            value_type=rewrite(d.value_type),
            defined_from=rewrite(d.defined_from, True),
            reexport_of=None,
            literal_parameters=tuple(
                (p, v, rewrite(r)) for p, v, r in d.literal_parameters
            ),
            parameter_types=tuple(map(rewrite_types, d.parameter_types)),
        )

    result: list[Definition] = []
    for location, target in listed.items():
        for current in [target, *_all_members(target, members)]:
            place = relocated(current, target, location)
            d = dataclasses.replace(merged[current], private=False)
            result.append(rewritten(d, *place))
    hidden = {
        TypeRef(*key): (
            rewritten(d, *key),
            [rewritten(merged[m], *m) for m in _all_members(key, members)],
        )
        for key, d in merged.items()
        if d.is_type and key not in location_of
    }
    return _Resolved(result, hidden, paths)


def _all_members(key: Key, members: Mapping[Key, list[Key]]) -> list[Key]:
    """The members of `key`, and of its nested types."""
    found: list[Key] = []
    pending = list(members.get(key, []))
    while pending:
        member = pending.pop(0)
        found.append(member)
        pending.extend(members.get(member, []))
    return found


def _merge(
    group: list[Definition], ancestors: Callable[[TypeRef], list[TypeRef]]
) -> Definition:
    """
    Merges the definitions of one name in one module, such as overloads and
    version branches: a type has the bases of all, in order; a result type,
    and the type of a value, is kept if all agree and is otherwise their
    nearest common base type, or unknown; a constant's value and the
    position of a variable-length parameter are kept if all agree. The
    position of an argument that names the result's type is kept if every
    definition that has one agrees: `decode(String)` keeps
    `<S> S decode(String, Class<S>)`'s.
    """
    if len(group) == 1:
        return group[0]
    first = next((d for d in group if d.is_type), group[0])
    named = {d.named_type for d in group if d.named_type is not None}
    length = max(len(d.returns) for d in group)
    returns = tuple(
        _common(
            [d.returns[i] if i < len(d.returns) else None for d in group], ancestors
        )
        for i in range(length)
    )
    return dataclasses.replace(
        first,
        bases=tuple(dict.fromkeys(b for d in group for b in d.bases)),
        returns=returns,
        # A type and a value may share a name (TypeScript's namespace and
        # constant `webcrypto`): the value's type is the name's.
        value_type=_common(
            [d.value_type for d in group if not d.is_type]
            or [d.value_type for d in group],
            ancestors,
        ),
        parameters=_merge_parameters([d.parameters for d in group]),
        named_type=named.pop() if len(named) == 1 else None,
        returns_this=all(d.returns_this for d in group),
        literal_parameters=_merge_literals([d.literal_parameters for d in group]),
        parameter_types=_merge_parameter_types([d.parameter_types for d in group]),
        # Constants are not overloaded: definitions that disagree on the
        # value (or do not all have one) give none.
        value=group[0].value if len({d.value for d in group}) == 1 else None,
        # A variable-length parameter is read only where every overload has
        # it at the same position.
        varargs=group[0].varargs if len({d.varargs for d in group}) == 1 else None,
    )


def _merge_literals(
    overloads: list[tuple[tuple[int, str, TypeRef | None], ...]],
) -> tuple[tuple[int, str, TypeRef | None], ...]:
    """
    The strings that overloads take, with their results: a string that two
    overloads give different results is left out.
    """
    results: dict[tuple[int, str], set[TypeRef | None]] = {}
    for literals in overloads:
        for position, value, result in literals:
            results.setdefault((position, value), set()).add(result)
    return tuple(
        (position, value, next(iter(found)))
        for (position, value), found in results.items()
        if len(found) == 1
    )


def _merge_parameter_types(
    overloads: list[tuple[frozenset[TypeRef] | None, ...]],
) -> tuple[frozenset[TypeRef] | None, ...]:
    """
    The object types each parameter accepts in any overload: an overload
    that does not know them makes them unknown.
    """
    length = max((len(types) for types in overloads), default=0)
    merged: list[frozenset[TypeRef] | None] = []
    for index in range(length):
        found: frozenset[TypeRef] | None = frozenset()
        for types in overloads:
            if index >= len(types):
                continue
            accepted = types[index]
            found = None if found is None or accepted is None else found | accepted
        merged.append(found)
    return tuple(merged)


def _common(
    types: list[TypeRef | None], ancestors: Callable[[TypeRef], list[TypeRef]]
) -> TypeRef | None:
    """
    The nearest type, breadth-first from the first of `types`, that each of
    them is or derives from; None if one is unknown or there is none.
    """
    first = types[0]
    if first is None or any(t is None for t in types):
        return None
    if all(t == first for t in types):
        return first
    others = [set(ancestors(t)) for t in types[1:] if t is not None]
    return next((a for a in ancestors(first) if all(a in o for o in others)), None)


def _merge_parameters(lists: list[tuple[str, ...]]) -> tuple[str, ...]:
    """
    The parameter names of overloads, numbered by the overload with the most
    parameters (names after "*" can only be given by name). A name that
    another overload has at a different position ends the list there, since
    the positions from it on are not certain. The name "_" marks a
    parameter that is given by position only (Swift's unlabeled
    parameters), so it never conflicts.
    """
    longest = max(lists, key=lambda names: len([n for n in names if n != "*"]))
    names = [name for name in longest if name != "*"]
    end = len(names)
    for parameters in lists:
        if "*" in parameters:
            parameters = parameters[: parameters.index("*")]
        for index, name in enumerate(parameters):
            if name != "_" and name in names and names.index(name) != index:
                end = min(end, names.index(name))
    return tuple(names[:end])
