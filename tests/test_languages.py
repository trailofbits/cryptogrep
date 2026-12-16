import importlib
import shutil
import sys
import types
from pathlib import Path

import pytest

from cryptogrep import plugin
from cryptogrep.languages import available_languages, load_plugin, shared_catalogs
from cryptogrep.scanner import BUILTIN_CATALOGS


def test_go_is_available() -> None:
    assert "go" in available_languages()


def test_load_plugin_reads_language_config() -> None:
    plugin = load_plugin("go")
    assert (plugin.name, plugin.extensions) == ("go", {"go"})
    assert len(plugin.fingerprint) == 64


def test_unknown_language_is_rejected() -> None:
    with pytest.raises(ValueError, match="unsupported language: cobol"):
        load_plugin("cobol")


@pytest.fixture
def plugin_copy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Copies the Go plugin and the core modules to `tmp_path`."""
    core = Path(plugin.__file__).parent
    for name in plugin.CORE_MODULES:
        shutil.copy(core / name, tmp_path / name)
    monkeypatch.setattr(plugin, "CORE_DIRECTORY", tmp_path)
    directory = tmp_path / "go"
    shutil.copytree(core / "languages" / "go", directory)
    (directory / "helpers.py").write_text("")
    return directory


@pytest.mark.parametrize(
    "name", ["model.py", "treesitter.py", "plugin.py", "catalog.py", "scopes.py"]
)
def test_fingerprint_covers_core_modules(plugin_copy: Path, name: str) -> None:
    before = plugin.fingerprint(plugin_copy)
    with (plugin_copy.parent / name).open("a") as f:
        f.write("\n")
    assert plugin.fingerprint(plugin_copy) != before


@pytest.mark.parametrize(
    "name", ["__init__.py", "helpers.py", "language.toml", "queries/go.scm"]
)
def test_fingerprint_covers_plugin_files(plugin_copy: Path, name: str) -> None:
    before = plugin.fingerprint(plugin_copy)
    with (plugin_copy / name).open("a") as f:
        f.write("\n")
    assert plugin.fingerprint(plugin_copy) != before


def test_fingerprint_covers_every_query_file(plugin_copy: Path) -> None:
    before = plugin.fingerprint(plugin_copy)
    (plugin_copy / "queries" / "extra.scm").write_text("")
    assert plugin.fingerprint(plugin_copy) != before


def test_fingerprint_covers_new_plugin_modules(plugin_copy: Path) -> None:
    before = plugin.fingerprint(plugin_copy)
    (plugin_copy / "more.py").write_text("")
    assert plugin.fingerprint(plugin_copy) != before


@pytest.mark.parametrize("distribution", ["tree-sitter", "tree-sitter-language-pack"])
def test_fingerprint_covers_tree_sitter_versions(
    plugin_copy: Path, monkeypatch: pytest.MonkeyPatch, distribution: str
) -> None:
    before = plugin.fingerprint(plugin_copy)
    installed = plugin.version

    def upgraded(name: str) -> str:
        return "999" if name == distribution else installed(name)

    monkeypatch.setattr(plugin, "version", upgraded)
    assert plugin.fingerprint(plugin_copy) != before


def test_fingerprint_is_stable(plugin_copy: Path) -> None:
    assert plugin.fingerprint(plugin_copy) == plugin.fingerprint(plugin_copy)


def test_plugin_class_must_be_a_language_plugin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = types.ModuleType("cryptogrep.languages.go")
    vars(module)["Plugin"] = object
    monkeypatch.setitem(sys.modules, "cryptogrep.languages.go", module)
    with pytest.raises(TypeError, match="Plugin must be a LanguagePlugin subclass"):
        load_plugin("go")


def make_plugin_package(
    directory: Path,
    name: str,
    grammars: dict[str, list[str]] | None = None,
    config: str = "",
) -> None:
    grammars = {"go": ["go"]} if grammars is None else grammars
    directory.mkdir()
    (directory / "__init__.py").write_text(
        "from cryptogrep.model import FileScan, SourceFile\n"
        "from cryptogrep.plugin import LanguagePlugin\n"
        "class Plugin(LanguagePlugin):\n"
        "    def scan_file(self, file: SourceFile, catalog: object) -> FileScan:\n"
        "        data = file.path.read_bytes()\n"
        "        return FileScan([], {file.path: self.digest(data)})\n"
    )
    listed = "".join(f"{g} = {extensions!r}\n" for g, extensions in grammars.items())
    (directory / "language.toml").write_text(
        f'name = "{name}"\n{config}\n[grammars]\n{listed}'.replace("'", '"')
    )
    (directory / "queries").mkdir()
    for grammar in grammars:
        (directory / "queries" / f"{grammar}.scm").write_text("(identifier) @name\n")


def test_language_name_must_match_package_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    make_plugin_package(tmp_path / "golang", "go")
    monkeypatch.syspath_prepend(tmp_path)
    module = importlib.import_module("golang")
    try:
        with pytest.raises(ValueError, match="name 'go' does not match .* 'golang'"):
            module.Plugin()
    finally:
        monkeypatch.delitem(sys.modules, "golang", raising=False)


def test_language_name_matching_package_name_is_accepted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    make_plugin_package(tmp_path / "golang2", "golang2")
    monkeypatch.syspath_prepend(tmp_path)
    module = importlib.import_module("golang2")
    try:
        assert module.Plugin().name == "golang2"
    finally:
        monkeypatch.delitem(sys.modules, "golang2", raising=False)


def test_grammar_is_chosen_by_extension() -> None:
    plugin = load_plugin("cpp")
    assert plugin.grammar_of(Path("a.c")) == "c"
    assert plugin.grammar_of(Path("a.h")) == "cpp"
    assert plugin.grammar_of(Path("a.cc")) == "cpp"
    assert plugin.grammar_of(Path("a.unknown")) == "cpp"
    assert plugin.grammar_of(Path("a.m")) == "objc"
    assert plugin.extensions == {
        "c",
        "m",
        "h",
        "hh",
        "hpp",
        "hxx",
        "h++",
        "cc",
        "cpp",
        "cxx",
        "c++",
    }


def test_parse_reports_the_grammar(tmp_path: Path) -> None:
    source = tmp_path / "a.c"
    source.write_text("int x;\n")
    assert load_plugin("cpp").parse(source).grammar == "c"
    assert load_plugin("cpp").parse(source, "cpp").grammar == "cpp"


def test_an_extension_in_two_grammars_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    make_plugin_package(
        tmp_path / "twice", "twice", grammars={"c": ["c"], "cpp": ["c", "cc"]}
    )
    monkeypatch.syspath_prepend(tmp_path)
    module = importlib.import_module("twice")
    try:
        with pytest.raises(
            ValueError, match="extension 'c' is listed for more than one grammar"
        ):
            module.Plugin()
    finally:
        monkeypatch.delitem(sys.modules, "twice", raising=False)


def test_member_separators() -> None:
    assert load_plugin("go").separator == "."
    assert load_plugin("cpp").separator == "::"


def test_catalogs_default_to_the_plugin_name() -> None:
    assert load_plugin("go").catalogs == ("go",)


@pytest.mark.parametrize("name", available_languages())
def test_catalogs_name_existing_directories(name: str) -> None:
    # A misspelt entry (`catalogs = ["jav"]`) would give an empty catalog.
    for catalog in load_plugin(name).catalogs:
        assert (BUILTIN_CATALOGS / catalog).is_dir(), (name, catalog)


def test_shared_catalogs_agree_with_the_plugins() -> None:
    assert shared_catalogs() == {
        name: list(plugin.catalogs)
        for name in available_languages()
        if (plugin := load_plugin(name)).catalogs != (name,)
    }


def test_catalogs_from_language_toml(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    make_plugin_package(tmp_path / "reader", "reader", config='catalogs = ["java"]')
    monkeypatch.syspath_prepend(tmp_path)
    module = importlib.import_module("reader")
    try:
        assert module.Plugin().catalogs == ("java",)
    finally:
        monkeypatch.delitem(sys.modules, "reader", raising=False)


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("noentries", "[]"),
        ("blankname", '[""]'),
        ("notalist", '"java"'),
        ("notnames", "[1]"),
    ],
)
def test_catalogs_must_be_a_non_empty_list_of_names(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, value: str
) -> None:
    # Each case has its own package: an imported package is not read again.
    make_plugin_package(tmp_path / name, name, config=f"catalogs = {value}")
    monkeypatch.syspath_prepend(tmp_path)
    module = importlib.import_module(name)
    config = tmp_path / name / "language.toml"
    try:
        with pytest.raises(ValueError) as raised:
            module.Plugin()
        assert str(raised.value) == (
            f"'{config}': catalogs must be a non-empty list of names"
        )
    finally:
        monkeypatch.delitem(sys.modules, name, raising=False)
