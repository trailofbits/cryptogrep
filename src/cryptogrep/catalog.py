from __future__ import annotations

import dataclasses
import hashlib
import json
import re
from collections import Counter, defaultdict
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NotRequired, TypedDict, TypeVar

from .classification import (
    ArgumentRules,
    CatalogError,
    Classification,
    Rules,
    check_rules,
    value_tables,
)
from .model import Symbol, TypeRef
from .registry import Registry, default_registry
from .validate import ValidationError, read_json, validate

__all__ = ["Catalog", "CatalogError", "Hit", "ModuleEntry", "dump_catalog"]

FORMAT_VERSION = 3
CLASSIFICATION_SUFFIX = ".classification.json"

V = TypeVar("V")


class ModuleEntry(TypedDict):
    """
    A module in a catalog: the version of the library it describes, the
    commit of the library's Git checkout if there was one, its symbols,
    optionally alternative paths, and type information about some of its
    symbols.
    """

    version: str
    commit: NotRequired[str]
    symbols: list[str]
    paths: NotRequired[list[str]]
    # Type -> its base types.
    types: NotRequired[dict[str, list[TypeRef]]]
    # Function or method -> its result types by position, None where unknown.
    returns: NotRequired[dict[str, list[TypeRef | None]]]
    # Field, variable or constant -> its type, None for a field of unknown type.
    fields: NotRequired[dict[str, TypeRef | None]]
    # Function -> result types that depend on the value of an argument.
    argument_returns: NotRequired[dict[str, ArgumentReturns]]
    # Function, method or type -> its parameter names in position order.
    parameters: NotRequired[dict[str, list[str]]]
    # Function, method or type -> the one type an object passed at a
    # position (1-based) has.
    parameter_types: NotRequired[dict[str, dict[int, TypeRef]]]
    # Constant -> its literal value.
    values: NotRequired[dict[str, str | int]]
    # Method -> the position (1-based) of its variable-length parameter.
    varargs: NotRequired[dict[str, int]]


class ArgumentReturns(TypedDict):
    """
    The result types of a function by the value of argument `argument`
    (1-based): a string literal, an integer literal or a constant of the
    module. Integer keys are written in decimal. With `named_type`, the
    result is of the type that the argument names (a Java class literal).
    Strings always match without regard to case.
    """

    argument: int
    strings: NotRequired[dict[str, list[TypeRef | None]]]
    integers: NotRequired[dict[str, list[TypeRef | None]]]
    constants: NotRequired[dict[str, list[TypeRef | None]]]
    named_type: NotRequired[bool]


@dataclass(frozen=True)
class Hit:
    """
    A catalog symbol that a usage site names. `classification` is the
    symbol's, with facts that argument values select still unknown, or None
    if no classification file covers the symbol; `arguments` says how
    argument values select them.
    """

    library: str
    module: str
    symbol: str
    classification: Classification | None
    # How the classification's facts follow from argument values.
    arguments: ArgumentRules = dataclasses.field(default_factory=dict)


# The module of a library: (library, module).
ModuleKey = tuple[str, str]


class Catalog:
    """
    An index of library symbols for one language, loaded from JSON files. A
    catalog (`<library>.json`, written by `cryptogrep build`) declares the
    symbols of a library's modules:

        {"library": "OpenSSL", "version": 3, "modules": {
            "openssl/evp.h": {"version": "3.4.0", "symbols": ["EVP_rc4"]}}}

    A module may also give the base types of its types, the result types of
    its functions and methods, and the types of fields, variables and
    constants. A listed field with no known type has a null entry. Each known
    type gives the module that declares it and its name:

        "crypto/cipher": {"version": "go1.27.5",
            "symbols": ["AEAD", "AEAD.Seal", "NewGCM", "StreamReader.S"],
            "types": {"AEAD": []},
            "returns": {"NewGCM": [{"module": "crypto/cipher", "name": "AEAD"},
                                   null]},
            "fields": {"StreamReader.S": {"module": "crypto/cipher",
                                          "name": "Stream"}}}

    A module may also give the literal values of its constants, so that
    code that joins constants into a string can be read:

        "android.security.keystore": {"version": "37.2-r2",
            "symbols": ["KeyProperties.KEY_ALGORITHM_AES"],
            "values": {"KeyProperties.KEY_ALGORITHM_AES": "AES"}}

    Plugins read the type information through `declares`, `is_type`, `bases`,
    `returns`, `is_field`, `field_type`, `parameters`, `parameter_type`, `value` and
    `varargs`;
    members of a type are named `Type<separator>member` with the language's
    separator.

    A classification file (`<library>.classification.json`, curated) says
    what the symbols are and do, by module default, prefix or exact symbol:

        {"library": "OpenSSL", "version": 3, "modules": {
            "openssl/evp.h": {"symbols": {"EVP_rc4": {"algorithm": "RC4"}}}}}

    A classification file can only classify modules that the catalogs added
    before it declare.
    """

    def __init__(
        self,
        registry: Registry | None = None,
        ignore_algorithms: re.Pattern[str] | None = None,
    ) -> None:
        self._registry = registry or default_registry()
        self._ignore_algorithms = ignore_algorithms
        self._libraries: set[str] = set()
        self._symbols: dict[ModuleKey, set[str]] = defaultdict(set)
        # The library modules each path names, in the order they were added.
        # Names are looked up per module rather than indexed per path,
        # since a C header's module has many paths (the headers that
        # include it).
        self._keys: dict[str, dict[ModuleKey, None]] = defaultdict(dict)
        self._rules: dict[ModuleKey, Rules] = {}
        # Which file classified each (module, rule), to reject a second one.
        self._owners: dict[tuple[ModuleKey, str], str] = {}
        self._hits: dict[tuple[ModuleKey, str], list[Hit]] = {}
        # Type information, by (module, name). A type reference names a
        # module, not a library (Tink's types refer to `crypto/cipher`), so
        # the paths of a module are those every library gives it, and the
        # modules of a path those of every library.
        self._module_paths: dict[str, set[str]] = defaultdict(set)
        self._path_modules: dict[str, dict[str, None]] = defaultdict(dict)
        self._bases: dict[tuple[str, str], list[TypeRef]] = {}
        self._returns: dict[tuple[str, str], list[TypeRef | None]] = {}
        self._fields: dict[tuple[str, str], TypeRef | None] = {}
        self._argument_returns: dict[tuple[str, str], _ByArgument] = {}
        self._parameters: dict[tuple[str, str], tuple[str, ...]] = {}
        self._parameter_types: dict[tuple[str, str], dict[int, TypeRef]] = {}
        self._values: dict[tuple[str, str], str | int] = {}
        self._varargs: dict[tuple[str, str], int] = {}
        self._fingerprint_data: list[tuple[str, dict[str, Any]]] = []
        self._fingerprint: str | None = None
        # The names that two or more modules of a library declare, by
        # library, computed when first needed.
        self._shared: dict[str, frozenset[str]] = {}

    def add_dirs(
        self, directories: Iterable[Path], prevalidated: Collection[Path] = ()
    ) -> None:
        """
        Adds the catalogs (`*.json`) of every directory in order, then their
        classification files (`*.classification.json`) in the same order, so
        that a classification file covers symbols that catalogs in later
        directories add. Missing directories are ignored. Files in the
        `prevalidated` directories (the built-in catalogs, which the test
        suite validates) skip the JSON Schema check and the check of each
        rule's facts against the registry, the slowest parts of loading.
        """
        existing = [directory for directory in directories if directory.is_dir()]
        for directory in existing:
            check_schema = directory not in prevalidated
            for path in sorted(directory.glob("*.json")):
                if not path.name.endswith(".json"):
                    continue
                if not path.name.endswith(CLASSIFICATION_SUFFIX):
                    self.add_symbols_file(path, check_schema)
        for directory in existing:
            check_schema = directory not in prevalidated
            for path in sorted(directory.glob(f"*{CLASSIFICATION_SUFFIX}")):
                if path.name.endswith(CLASSIFICATION_SUFFIX):
                    self.add_classification_file(path, check_schema)

    def add_symbols_file(self, path: Path, check_schema: bool = True) -> None:
        self.add_symbols(_read(path), f"'{path}'", check_schema)

    def add_classification_file(self, path: Path, check_schema: bool = True) -> None:
        self.add_classification(_read(path), f"'{path}'", check_schema)

    def add_symbols(self, data: object, source: str, check_schema: bool = True) -> None:
        """
        Adds a parsed catalog. Raises `CatalogError` if it is invalid, with a
        message that starts with `source` (for a file, its quoted path).
        Without `check_schema`, `data` must be known to match the schema.
        """
        if check_schema:
            _validate("catalog", data, source)
        assert isinstance(data, dict)
        library = data["library"]
        for module, entry in data["modules"].items():
            _check_types(entry, source, module)
        for module, entry in data["modules"].items():
            key = (library, module)
            self._symbols[key].update(entry["symbols"])
            paths = entry.get("paths", [module])
            self._module_paths[module].update(paths)
            for path in paths:
                self._keys[path][key] = None
                self._path_modules[path][module] = None
            for name, bases in entry.get("types", {}).items():
                self._bases[(module, name)] = [_ref(b) for b in bases]
            for name, results in entry.get("returns", {}).items():
                self._returns[(module, name)] = _refs(results)
            for name, field_type in entry.get("fields", {}).items():
                self._fields[(module, name)] = (
                    None if field_type is None else _ref(field_type)
                )
            for name, table in entry.get("argument_returns", {}).items():
                self._argument_returns[(module, name)] = _ByArgument.from_data(
                    module, table
                )
            for name, names in entry.get("parameters", {}).items():
                self._parameters[(module, name)] = tuple(names)
            for name, types in entry.get("parameter_types", {}).items():
                self._parameter_types[(module, name)] = {
                    int(position): _ref(ref) for position, ref in types.items()
                }
            for name, value in entry.get("values", {}).items():
                self._values[(module, name)] = value
            for name, position in entry.get("varargs", {}).items():
                self._varargs[(module, name)] = position
        self._libraries.add(library)
        self._hits.clear()
        self._shared.pop(library, None)
        self._fingerprint_data.append((library, data["modules"]))
        self._fingerprint = None

    def add_classification(
        self, data: object, source: str, check_schema: bool = True
    ) -> None:
        """
        Adds a parsed classification file. Raises `CatalogError` if it is
        invalid, with a message that starts with `source`. Without
        `check_schema`, `data` must be known to match the schema; the checks
        against the catalogs and the registry still apply.
        """
        if check_schema:
            _validate("classification", data, source)
        assert isinstance(data, dict)
        library = data["library"]
        if library not in self._libraries:
            raise CatalogError(f"{source}: no catalog for library '{library}'")
        modules: dict[str, Any] = data["modules"]
        tables_data: dict[str, Any] = data.get("tables", {})
        library_symbols = frozenset(
            name
            for (owner, _), names in self._symbols.items()
            if owner == library
            for name in names
        )
        for module, entry in modules.items():
            key = (library, module)
            if key not in self._symbols:
                raise CatalogError(
                    f"{source}: modules.{module}: no catalog declares this module "
                    f"for library '{library}'"
                )
            check_rules(
                entry,
                frozenset(self._symbols[key]),
                self._registry,
                source,
                module,
                tables_data,
                library,
                library_symbols,
                merged=check_schema,
                facts=check_schema,
            )
            for rule in _rule_names(entry):
                other = self._owners.get((key, rule))
                if other is not None:
                    raise CatalogError(
                        f"{source}: modules.{module}.{rule}: also classified in {other}"
                    )
        tables = value_tables(data, self._registry, source)
        for module, entry in modules.items():
            key = (library, module)
            for rule in _rule_names(entry):
                self._owners[(key, rule)] = source
            rules = Rules.from_data(entry, tables)
            self._rules[key] = _merge(self._rules.get(key), rules)
        self._hits.clear()

    @property
    def fingerprint(self) -> str:
        """
        A digest of the catalog data that plugins read: the symbols, paths
        and type information of the catalogs added, in order. Classification
        files, the versions catalogs were built from and `ignore_algorithms`
        do not change it.
        """
        if self._fingerprint is None:
            keys = (
                "paths",
                "symbols",
                "types",
                "returns",
                "fields",
                "argument_returns",
                "parameters",
                "parameter_types",
                "values",
                "varargs",
            )
            data = [
                [
                    library,
                    {m: {k: e[k] for k in keys if k in e} for m, e in mods.items()},
                ]
                for library, mods in self._fingerprint_data
            ]
            text = json.dumps(data, sort_keys=True, separators=(",", ":"))
            self._fingerprint = hashlib.sha256(text.encode("utf-8")).hexdigest()
        return self._fingerprint

    # Type information for plugins. None of these depend on classification
    # files or `ignore_algorithms`.

    def parameters(self, symbol: Symbol) -> tuple[str, ...]:
        """
        The parameter names of the function, method or type `symbol` in
        position order, so that plugins can match keyword arguments to
        positions; () if no catalog knows them.
        """
        return self._first(self._parameters, symbol) or ()

    def parameter_type(self, symbol: Symbol, position: int) -> Symbol | None:
        """
        The one catalog type that an object passed as argument `position`
        (1-based) of the function, method or type (constructor) `symbol`
        has, if the catalog records one.
        """
        ref = (self._first(self._parameter_types, symbol) or {}).get(position)
        return None if ref is None else self._symbol(ref)

    def value(self, symbol: Symbol) -> str | int | None:
        """The literal value of the constant `symbol`, if the catalog records one."""
        return self._first(self._values, symbol)

    def varargs(self, symbol: Symbol) -> int | None:
        """
        The position (1-based) of the variable-length parameter of the method
        `symbol`, whose values plugins pass as one list, if it has one.
        """
        return self._first(self._varargs, symbol)

    def declares(self, symbol: Symbol) -> bool:
        """Whether a catalog lists `symbol.name` under one of its modules."""
        return any(
            symbol.name in self._symbols[key]
            for path in symbol.modules
            for key in self._keys.get(path, ())
        )

    def same_symbol(self, left: Symbol, right: Symbol) -> bool:
        """Whether two paths resolve to the same named catalog declarations."""
        if left.name != right.name:
            return False
        modules = self._declaring_modules(left)
        return bool(modules) and modules == self._declaring_modules(right)

    def shared(self, library: str, name: str) -> bool:
        """
        Whether two modules of `library` declare a symbol named `name`, so
        that the name alone does not say which of them it is.
        """
        if library not in self._shared:
            counts = Counter(
                symbol
                for (owner, _), names in self._symbols.items()
                if owner == library
                for symbol in names
            )
            self._shared[library] = frozenset(n for n, c in counts.items() if c > 1)
        return name in self._shared[library]

    def is_type(self, symbol: Symbol) -> bool:
        """Whether a catalog lists `symbol` as a type."""
        return self._first(self._bases, symbol) is not None

    def bases(self, symbol: Symbol) -> list[Symbol]:
        """The base types of the type `symbol`, in declaration order."""
        return [self._symbol(ref) for ref in self._first(self._bases, symbol) or []]

    def returns(
        self,
        symbol: Symbol,
        arguments: Sequence[str | int | Symbol | None] = (),
    ) -> tuple[Symbol | None, ...]:
        """
        The result types of the function or method `symbol` by position, None
        where unknown; () if no catalog knows them. `arguments` are the
        values of a call's arguments where known (a literal, or the symbol
        of a constant or a type), which some functions' result types depend
        on.
        """
        results = self._first(self._returns, symbol) or []
        by_argument = self._first(self._argument_returns, symbol)
        if by_argument is not None and by_argument.named_type:
            index = by_argument.position - 1
            value = arguments[index] if index < len(arguments) else None
            if isinstance(value, Symbol) and self.is_type(value):
                return (value,)
        elif by_argument is not None:
            results = by_argument.results(arguments, self._module_paths) or results
        return tuple(None if r is None else self._symbol(r) for r in results)

    def is_field(self, symbol: Symbol) -> bool:
        """Whether the catalog records a field, even when its type is unknown."""
        return any(
            (module, symbol.name) in self._fields
            for path in symbol.modules
            for module in self._path_modules.get(path, ())
        )

    def field_type(self, symbol: Symbol) -> Symbol | None:
        """The type of the field, variable or constant `symbol`, if known."""
        ref = self._first(self._fields, symbol)
        return None if ref is None else self._symbol(ref)

    def _first(self, table: Mapping[tuple[str, str], V], symbol: Symbol) -> V | None:
        for path in sorted(symbol.modules):
            for module in self._path_modules.get(path, ()):
                if (module, symbol.name) in table:
                    return table[(module, symbol.name)]
        return None

    def _symbol(self, ref: TypeRef) -> Symbol:
        """The symbol of a type: its name under the paths of its module."""
        paths = self._module_paths.get(ref.module) or {ref.module}
        return Symbol(ref.name, frozenset(paths))

    @property
    def registry(self) -> Registry:
        return self._registry

    def ignores(self, algorithm: str | None) -> bool:
        """Match the displayed name only when the finding has one."""
        ignore = self._ignore_algorithms
        return (
            algorithm is not None
            and ignore is not None
            and ignore.search(algorithm) is not None
        )

    def lookup(self, symbol: Symbol) -> list[Hit]:
        """
        Returns one hit per library module that declares `symbol` under one
        of its module paths and per classification of the symbol there (one
        if it is unclassified).
        """
        keys = self._declaring_modules(symbol)
        return [hit for key in keys for hit in self._hits_of(key, symbol.name)]

    def _declaring_modules(self, symbol: Symbol) -> dict[ModuleKey, None]:
        """Return distinct declaring modules in lookup order."""
        keys: dict[ModuleKey, None] = {}
        for module_path in sorted(symbol.modules):
            for key in self._keys.get(module_path, ()):
                if symbol.name in self._symbols[key]:
                    keys[key] = None
        return keys

    def _hits_of(self, key: ModuleKey, name: str) -> list[Hit]:
        hits = self._hits.get((key, name))
        if hits is None:
            rules = self._rules.get(key)
            found = list(rules.resolve(name)) if rules else []
            arguments = rules.arguments_of(name) if rules else ()
            hits = [
                Hit(
                    library=key[0],
                    module=key[1],
                    symbol=name,
                    classification=classification,
                    arguments=rule,
                )
                for classification, rule in zip(found, arguments, strict=True)
            ] or [Hit(key[0], key[1], name, None)]
            self._hits[(key, name)] = hits
        return hits


def _read(path: Path) -> object:
    try:
        return read_json(path)
    except ValidationError as e:
        raise CatalogError(str(e)) from e


def _validate(schema_name: str, data: object, source: str) -> None:
    try:
        validate(schema_name, data, source)
    except ValidationError as e:
        raise CatalogError(str(e)) from e


def _check_types(entry: Mapping[str, Any], source: str, module: str) -> None:
    """
    Checks that the types, the functions with result types, parameter names
    or varargs and the constants with values are symbols of the module, as are
    the constants that result types depend on, and that parameter names
    other than `_` are distinct. Fields need not be: a field that is not a
    symbol has a type, for following chains such as `cert.PublicKey.N`, but
    is not reported.
    """
    symbols = set(entry["symbols"])
    for table in (
        "types",
        "returns",
        "argument_returns",
        "parameters",
        "parameter_types",
        "values",
        "varargs",
    ):
        for name in entry.get(table, {}):
            if name not in symbols:
                raise CatalogError(
                    f"{source}: modules.{module}.{table}.{name}: "
                    "not a symbol of this module"
                )
    for name, names in entry.get("parameters", {}).items():
        # `_` marks a parameter given by position only, so it may repeat.
        named = [n for n in names if n != "_"]
        if len(set(named)) != len(named):
            raise CatalogError(
                f"{source}: modules.{module}.parameters.{name}: "
                "must be a non-empty list of distinct parameter names"
            )
    for name, by_argument in entry.get("argument_returns", {}).items():
        for constant in by_argument.get("constants", {}):
            if constant not in symbols:
                raise CatalogError(
                    f"{source}: modules.{module}.argument_returns.{name}."
                    f"constants.{constant}: not a symbol of this module"
                )


def _ref(data: Mapping[str, str]) -> TypeRef:
    return TypeRef(data["module"], data["name"])


def _refs(results: list[Any]) -> list[TypeRef | None]:
    return [None if r is None else _ref(r) for r in results]


@dataclass(frozen=True)
class _ByArgument:
    """
    Result types of a function of `module` by the value of one argument, or
    with `named_type`, the type that the argument names. Strings match
    without regard to case.
    """

    module: str
    position: int
    strings: dict[str, list[TypeRef | None]]
    integers: dict[int, list[TypeRef | None]]
    constants: dict[str, list[TypeRef | None]]
    named_type: bool = False

    @staticmethod
    def from_data(module: str, data: Mapping[str, Any]) -> _ByArgument:
        return _ByArgument(
            module=module,
            position=data["argument"],
            strings={k.lower(): _refs(v) for k, v in data.get("strings", {}).items()},
            integers={int(k): _refs(v) for k, v in data.get("integers", {}).items()},
            constants={k: _refs(v) for k, v in data.get("constants", {}).items()},
            named_type=data.get("named_type", False),
        )

    def results(
        self,
        arguments: Sequence[str | int | Symbol | None],
        module_paths: Mapping[str, set[str]],
    ) -> list[TypeRef | None] | None:
        """The result types for these argument values, None if none match."""
        index = self.position - 1
        value = arguments[index] if index < len(arguments) else None
        if isinstance(value, str):
            return self.strings.get(value.lower())
        if isinstance(value, int):
            return self.integers.get(value)
        if isinstance(value, Symbol):
            paths = module_paths.get(self.module) or {self.module}
            if value.modules & paths:
                return self.constants.get(value.name)
        return None


def _rule_names(entry: Mapping[str, Any]) -> list[str]:
    """The rules of a module entry as in messages: `default`, `prefixes.<p>`, …"""
    names = ["default"] if "default" in entry else []
    for kind in ("prefixes", "symbols"):
        names += [f"{kind}.{name}" for name in entry.get(kind, {})]
    return names


def _merge(rules: Rules | None, more: Rules) -> Rules:
    """Rules from two files, which classify different rules of a module."""
    if rules is None:
        return more
    return Rules(
        default=more.default if more.default is not None else rules.default,
        prefixes=rules.prefixes | more.prefixes,
        symbols=rules.symbols | more.symbols,
        arguments=rules.arguments | more.arguments,
    )


def dump_catalog(library: str, modules: Mapping[str, ModuleEntry]) -> str:
    """
    Serializes a catalog in the format read by `Catalog`, sorted so that
    regenerated files diff cleanly.
    """
    data = {
        "library": library,
        "version": FORMAT_VERSION,
        "modules": {
            module: _dump_module(entry) for module, entry in sorted(modules.items())
        },
    }
    return json.dumps(data, indent=4, ensure_ascii=False) + "\n"


def _dump_module(entry: ModuleEntry) -> dict[str, Any]:
    def ref(ref: TypeRef | None) -> dict[str, str] | None:
        return None if ref is None else {"module": ref.module, "name": ref.name}

    data: dict[str, Any] = {"version": entry["version"]}
    if "commit" in entry:
        data["commit"] = entry["commit"]
    if "paths" in entry:
        data["paths"] = list(entry["paths"])
    data["symbols"] = sorted(set(entry["symbols"]))
    if types := entry.get("types"):
        data["types"] = {n: [ref(b) for b in bs] for n, bs in sorted(types.items())}
    if returns := entry.get("returns"):
        data["returns"] = {n: [ref(r) for r in rs] for n, rs in sorted(returns.items())}
    if fields := entry.get("fields"):
        data["fields"] = {n: ref(t) for n, t in sorted(fields.items())}
    if parameters := entry.get("parameters"):
        data["parameters"] = {n: list(p) for n, p in sorted(parameters.items())}
    if parameter_types := entry.get("parameter_types"):
        data["parameter_types"] = {
            name: {str(p): ref(t) for p, t in sorted(types.items())}
            for name, types in sorted(parameter_types.items())
        }
    if values := entry.get("values"):
        data["values"] = dict(sorted(values.items()))
    if varargs := entry.get("varargs"):
        data["varargs"] = dict(sorted(varargs.items()))
    if argument_returns := entry.get("argument_returns"):
        data["argument_returns"] = {
            name: {
                "argument": table["argument"],
                **{
                    kind: {
                        value: [ref(r) for r in results]
                        for value, results in sorted(table[kind].items())
                    }
                    for kind in ("strings", "integers", "constants")
                    if kind in table
                },
                **({"named_type": True} if table.get("named_type") else {}),
            }
            for name, table in sorted(argument_returns.items())
        }
    return data
