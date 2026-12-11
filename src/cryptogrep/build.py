from __future__ import annotations

import dataclasses
import fnmatch
import os
import subprocess
from collections import deque
from collections.abc import Callable, Sequence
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
            text=True,
            env=environment,
        )
    except OSError:
        return None
    return result.stdout.strip() if result.returncode == 0 else None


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
) -> BuildResult:
    """
    Builds a catalog of the symbols of the library source under `root`, with
    their type information, in version `version` of the library. Every
    module records the version and, if `root` is in a Git checkout, its
    commit. `prefix` is joined to every module name with a
    slash, e.g. a Go module path. Paths matching the plugin's
    `library_excludes` or `excludes` are skipped. Files that cannot be read
    are logged, skipped and listed in the result.

    Members that the library's types inherit are copied onto them: from
    the library's own types (e.g. `hash.Hash.Sum`, inherited by
    `hash.Hash32`), so that each copy can be classified on its own, and
    from types defined under `type_roots` (e.g. `io.Writer.Write`, inherited
    by `hash.Hash`), since no catalog describes the type sources.
    Fields of struct types are listed as symbols only if `<module>.<name>`
    matches one of the `fields` patterns; the others keep their type, so
    that plugins can follow them, but are not reported. A pattern that
    matches no field is logged as a warning. Constants that are object-like
    macros (C and C++) are listed only if `<module>.<name>` matches one of
    the `constants` patterns, as are aliases of constants; a pattern that
    matches none is logged as a warning.

    `grammar` parses every file with that grammar of the plugin instead of
    the one its extension selects. An alias (an object-like macro defined as
    another name) is listed only if the library lists the name it stands
    for. References a plugin writes without a module (C and C++ name types,
    not files) are resolved by the plugin against the library's types.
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
        [plugin], {}, [*plugin.library_excludes, *excludes], default_plugin=plugin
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

    found = _resolve_names(plugin, _keep_aliases(found, selected))
    for pattern in unmatched_constants:
        logger.warning(f"no constant matches '{pattern}'")
    own = {definition.module for definition in found}

    def qualify(ref: TypeRef) -> TypeRef:
        # Plugins name the library's own modules without the prefix.
        if ref.module in own:
            return TypeRef(join_module(prefix, ref.module), ref.name)
        return ref

    library_definitions = [
        dataclasses.replace(
            d,
            module=join_module(prefix, d.module),
            bases=tuple(map(qualify, d.bases)),
            returns=tuple(r and qualify(r) for r in d.returns),
            value_type=d.value_type and qualify(d.value_type),
            defined_from=d.defined_from and qualify(d.defined_from),
        )
        for d in found
    ]
    sources = _TypeSources(plugin, type_roots, definitions)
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
    library_definitions = _inherit(library_definitions, sources)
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
            if len(paths := including.get(d.module, [])) > 1:
                entry["paths"] = paths
        if not d.is_field:
            entry["symbols"].append(d.name)
        elif matching := [
            pattern
            for pattern in fields
            if fnmatch.fnmatchcase(f"{d.module}.{d.name}", pattern)
        ]:
            entry["symbols"].append(d.name)
            for pattern in matching:
                unmatched.pop(pattern, None)
        if d.is_type:
            entry.setdefault("types", {})[d.name] = [
                base for base in d.bases if known(base)
            ]
        returns = [known(result) for result in d.returns]
        if any(returns):
            entry.setdefault("returns", {})[d.name] = returns
        if value_type := known(d.value_type):
            entry.setdefault("fields", {})[d.name] = value_type
    for pattern in unmatched:
        logger.warning(f"no field matches '{pattern}'")
    return BuildResult(dump_catalog(library, modules), unreadable)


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


def _keep_aliases(
    definitions: list[Definition], selected: Callable[[Definition], bool]
) -> list[Definition]:
    """
    Drops the constants that are not `selected`, and the aliases whose name
    does not stand for one of the library's other symbols, directly or
    through other aliases, unless they stand for a constant and are
    `selected` themselves.
    """
    constants = {d.name for d in definitions if d.is_constant}
    kept = [d for d in definitions if not d.is_constant or selected(d)]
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
                if alias.alias_of in constants:
                    constants.add(alias.name)
                changed = True
    return [d for d in kept if d.alias_of is None or d.name in names]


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

    def type(self, ref: TypeRef) -> tuple[Definition, list[Definition]] | None:
        """The type `ref` and its members, if a type root defines it."""
        definitions = self.module(ref.module)
        for definition in definitions:
            if definition.is_type and definition.name == ref.name:
                members = [
                    d
                    for d in definitions
                    if d.name.startswith(f"{ref.name}{self.separator}")
                ]
                return definition, members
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


def _inherit(definitions: list[Definition], sources: _TypeSources) -> list[Definition]:
    """
    Copies the members that types inherit onto the types, nearest base
    first, unless a type has a member of that name already: the fields of
    the type a type is defined from, and the members of bases from the
    library's own types, whose bases stay, and from type sources, whose
    bases are dropped. Copies let a classification say what an inherited
    member does on each type, e.g. that `hash.Hash32.Write` feeds a
    checksum rather than a cryptographic hash.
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
        if ref.module in modules:
            return library_types.get(ref)
        return sources.type(ref) if sources.roots else None

    def copy(into: Definition, owner: TypeRef, members: list[Definition]) -> None:
        for member in members:
            name = f"{into.name}{member.name[len(owner.name) :]}"
            if (into.module, name) not in names:
                names.add((into.module, name))
                result.append(
                    dataclasses.replace(member, module=into.module, name=name)
                )

    for d in definitions:
        if not d.is_type:
            result.append(d)
            continue
        if d.defined_from and (source := find(d.defined_from)):
            fields = [member for member in source[1] if member.is_field]
            copy(d, d.defined_from, fields)
        kept: list[TypeRef] = []
        queue = deque(d.bases)
        seen: set[TypeRef] = {TypeRef(d.module, d.name)}
        while queue:
            base = queue.popleft()
            if base in seen:
                continue
            seen.add(base)
            source = find(base)
            if base in d.bases and (base.module in modules or source is None):
                kept.append(base)
            if source is None:
                continue
            source_type, members = source
            copy(d, base, members)
            queue.extend(source_type.bases)
        result.append(dataclasses.replace(d, bases=tuple(kept)))
    return result
