import hashlib
import io
import re
from dataclasses import dataclass
from pathlib import Path

import pytest

from cryptogrep.catalog import Catalog
from cryptogrep.languages import load_plugin
from cryptogrep.languages.cpp.names import qualified_name
from cryptogrep.model import LocalOrigin, SourceFile
from cryptogrep.plugin import Parsed
from cryptogrep.treesitter import matches, node_text

PROJECT = Path(__file__).parent / "fixtures" / "cpp" / "project"


def local(path: Path) -> SourceFile:
    return SourceFile(path, LocalOrigin())


def write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def declaring(*names: str) -> Catalog:
    """A catalog declaring `names` in the headers these tests include."""
    modules = ("lib.h", "openssl/evp.h", "openssl/rand.h", "openssl/sha.h")
    catalog = Catalog()
    catalog.add_symbols(
        {
            "library": "test",
            "version": 3,
            "modules": {m: {"version": "1", "symbols": list(names)} for m in modules},
        },
        "test",
        check_schema=False,
    )
    return catalog


SHA = declaring("SHA256", "SHA1", "RAND_bytes")


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def digests(*paths: Path) -> dict[Path, str]:
    return {path: sha256(path) for path in paths}


@pytest.mark.parametrize(
    "call, name",
    [
        ("a::b()", "a::b"),
        ("std::make_unique<Botan::AES_128>()", "std::make_unique"),
        ("a::b<c<d>, e>::f()", "a::b::f"),
        ("Botan::HashFunction::create()", "Botan::HashFunction::create"),
        ("::RAND_bytes()", "RAND_bytes"),
        ("ns :: make<T>()", "ns::make"),
        ("std::operator<<(a, b)", "std::operator<<"),
        ("ns::template make<int>()", "ns::make"),
        ("x::~Y()", "x::~Y"),
    ],
)
def test_qualified_names(tmp_path: Path, call: str, name: str) -> None:
    source = write(tmp_path / "main.cpp", f"#include <lib.h>\nvoid f() {{ {call}; }}\n")
    [site] = load_plugin("cpp").scan_file(local(source), declaring(name)).sites
    assert site.target.name == name


def test_template_arguments_are_not_part_of_the_name(tmp_path: Path) -> None:
    source = tmp_path / "main.cpp"
    source.write_text(
        "#include <lib.h>\n"
        "void f() { derive<Key>(x); lib::derive<Key, 32>(y); lib::Box<int>::make(); }\n"
    )
    catalog = declaring("derive", "lib::derive", "lib::Box::make")
    sites = load_plugin("cpp").scan_file(local(source), catalog).sites
    assert [site.target.name for site in sites] == [
        "derive",
        "lib::derive",
        "lib::Box::make",
    ]


def test_includes_are_followed_transitively_through_cycles() -> None:
    file = local(PROJECT / "src" / "main.c")
    result = load_plugin("cpp").scan_file(file, SHA)
    [site] = [site for site in result.sites if site.target.name == "SHA256"]
    assert site.target.modules == {
        "../include/app/crypto.h",
        "util.h",
        "crypto.h",
        "openssl/sha.h",
    }
    headers = PROJECT / "include" / "app"
    assert result.dependencies == digests(
        file.path, (headers / "crypto.h").resolve(), (headers / "util.h").resolve()
    )


def write_cycle(directory: Path) -> None:
    """`a.h` and `b.h` include each other; only `c.h` reaches OpenSSL."""
    write(directory / "a.h", '#include "b.h"\n#include "c.h"\n')
    write(directory / "b.h", '#include "a.h"\n')
    write(directory / "c.h", "#include <openssl/sha.h>\n")
    write(
        directory / "file2.c",
        '#include "b.h"\nvoid g(void) { SHA256(d, 1, o); }\n',
    )


def test_include_cycles_give_the_same_result_whatever_was_scanned_before(
    tmp_path: Path,
) -> None:
    write_cycle(tmp_path)
    plugin = load_plugin("cpp")
    plugin.scan_file(local(tmp_path / "a.h"), SHA)
    result = plugin.scan_file(local(tmp_path / "file2.c"), SHA)
    [site] = result.sites
    assert site.target.modules == {"a.h", "b.h", "c.h", "openssl/sha.h"}
    assert result.dependencies == digests(
        tmp_path / "file2.c", *((tmp_path / f"{name}.h").resolve() for name in "abc")
    )


def test_a_scanned_header_in_a_cycle_is_not_its_own_dependency(
    tmp_path: Path,
) -> None:
    write_cycle(tmp_path)
    result = load_plugin("cpp").scan_file(local(tmp_path / "a.h"), SHA)
    assert result.dependencies == digests(
        tmp_path / "a.h", *((tmp_path / f"{name}.h").resolve() for name in "bc")
    )


def test_deep_include_chains_are_followed(tmp_path: Path) -> None:
    depth = 2000
    for index in range(depth):
        write(tmp_path / f"h{index}.h", f'#include "h{index + 1}.h"\n')
    write(tmp_path / f"h{depth}.h", "#include <openssl/sha.h>\n")
    write(tmp_path / "main.c", '#include "h0.h"\nvoid g(void) { SHA256(d, 1, o); }\n')
    result = load_plugin("cpp").scan_file(local(tmp_path / "main.c"), SHA)
    [site] = result.sites
    assert "openssl/sha.h" in site.target.modules
    assert len(result.dependencies) == depth + 2


def test_an_unreadable_header_is_logged_and_treated_as_unresolved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, log_sink: io.StringIO
) -> None:
    secret = write(tmp_path / "secret.h", "#include <openssl/sha.h>\n").resolve()
    write(
        tmp_path / "m.c",
        '#include <openssl/rand.h>\n#include "secret.h"\n'
        "void g(void) { RAND_bytes(b, 1); }\n",
    )
    plugin = load_plugin("cpp")
    parse = plugin.parse

    def failing_parse(path: Path, grammar: str | None = None) -> Parsed:
        if path == secret:
            raise PermissionError(13, "Permission denied", str(path))
        return parse(path, grammar)

    monkeypatch.setattr(plugin, "parse", failing_parse)
    [site] = plugin.scan_file(local(tmp_path / "m.c"), SHA).sites
    assert site.target.modules == {"openssl/rand.h", "secret.h"}
    assert f"cannot read '{secret}'\n" in log_sink.getvalue()
    assert "WARNING" in log_sink.getvalue()


def test_a_macro_include_is_ignored(tmp_path: Path) -> None:
    write(tmp_path / "CONFIG_FILE", "#include <openssl/rand.h>\n")
    write(
        tmp_path / "m.c",
        "#include <openssl/sha.h>\n#include CONFIG_FILE\n"
        "void g(void) { SHA256(d, 1, o); }\n",
    )
    result = load_plugin("cpp").scan_file(local(tmp_path / "m.c"), SHA)
    [site] = result.sites
    assert site.target.modules == {"openssl/sha.h"}
    assert result.dependencies == digests(tmp_path / "m.c")


def test_a_missing_local_header_is_a_module_and_a_dependency(
    tmp_path: Path,
) -> None:
    write(
        tmp_path / "m.c",
        '#include <openssl/sha.h>\n#include "config.h"\n'
        "void g(void) { SHA256(d, 1, o); }\n",
    )
    result = load_plugin("cpp").scan_file(local(tmp_path / "m.c"), SHA)
    [site] = result.sites
    assert site.target.modules == {"openssl/sha.h", "config.h"}
    # The cache notices when the header appears.
    assert result.dependencies == {
        **digests(tmp_path / "m.c"),
        (tmp_path / "config.h").resolve(): None,
    }


def test_an_unreadable_header_is_a_dependency(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = write(tmp_path / "secret.h", "").resolve()
    write(tmp_path / "m.c", '#include "secret.h"\n')
    plugin = load_plugin("cpp")
    parse = plugin.parse

    def failing_parse(path: Path, grammar: str | None = None) -> Parsed:
        if path == secret:
            raise PermissionError(13, "Permission denied", str(path))
        return parse(path, grammar)

    monkeypatch.setattr(plugin, "parse", failing_parse)
    assert plugin.scan_file(local(tmp_path / "m.c"), SHA).dependencies == {
        **digests(tmp_path / "m.c"),
        secret: None,
    }


def test_dependencies_are_the_digests_of_the_bytes_that_were_parsed(
    tmp_path: Path,
) -> None:
    header = write(tmp_path / "h.h", "#include <openssl/sha.h>\n").resolve()
    parsed = sha256(header)
    write(tmp_path / "a.c", '#include "h.h"\n')
    write(tmp_path / "b.c", '#include "h.h"\n')
    plugin = load_plugin("cpp")
    plugin.scan_file(local(tmp_path / "a.c"), SHA)
    # The header's includes were read while scanning a.c and are reused for
    # b.c, so b.c's result depends on the header as it was then.
    header.write_text("#include <openssl/md5.h>\n")
    result = plugin.scan_file(local(tmp_path / "b.c"), SHA)
    assert result.dependencies == {**digests(tmp_path / "b.c"), header: parsed}


@dataclass(frozen=True)
class StubOrigin:
    def uri(self, path: Path, start_line: int, end_line: int) -> str:
        return f"stub:{path.name}#{start_line}"


def test_sites_come_only_from_the_scanned_file(tmp_path: Path) -> None:
    write(
        tmp_path / "crypto.h",
        "#include <openssl/sha.h>\nstatic inline void h(void) { SHA1(d, 1, o); }\n",
    )
    write(tmp_path / "m.c", '#include "crypto.h"\nvoid g(void) { SHA256(d, 1, o); }\n')
    file = SourceFile(tmp_path / "m.c", StubOrigin())
    sites = load_plugin("cpp").scan_file(file, SHA).sites
    assert [site.target.name for site in sites] == ["SHA256"]
    assert all(site.location.file == file for site in sites)
    assert [str(site.location) for site in sites] == ["stub:m.c#2"]


def test_system_includes_are_not_followed_even_if_the_file_exists(
    tmp_path: Path,
) -> None:
    write(tmp_path / "lib.h", "#include <openssl/sha.h>\n")
    write(tmp_path / "m.c", "#include <lib.h>\nvoid g(void) { SHA256(d, 1, o); }\n")
    result = load_plugin("cpp").scan_file(local(tmp_path / "m.c"), SHA)
    [site] = result.sites
    assert site.target.modules == {"lib.h"}
    assert result.dependencies == digests(tmp_path / "m.c")


def test_module_files_is_the_header(tmp_path: Path) -> None:
    header = write(tmp_path / "openssl" / "evp.h", "int EVP_rc4(void);\n")
    plugin = load_plugin("cpp")
    assert plugin.module_files(tmp_path, "openssl/evp.h") == [header]
    assert plugin.module_files(tmp_path, "openssl/missing.h") == []
    assert plugin.module_files(tmp_path, "openssl") == []


def test_c_files_are_parsed_with_the_c_grammar(tmp_path: Path) -> None:
    text = (
        "#include <openssl/evp.h>\n"
        "void f(void) {\n"
        "  EVP_MD_CTX *new = EVP_MD_CTX_new();\n"
        "  EVP_DigestInit_ex(new, EVP_sha256(), NULL);\n"
        "}\n"
    )
    source = write(tmp_path / "m.c", text)
    catalog = declaring("EVP_MD_CTX_new", "EVP_DigestInit_ex", "EVP_sha256")
    sites = load_plugin("cpp").scan_file(local(source), catalog).sites
    names = [s.target.name for s in sites if s.target.name.startswith("EVP")]
    assert names == ["EVP_MD_CTX_new", "EVP_DigestInit_ex", "EVP_sha256"]


# The call patterns of the query-based plugin that the walker replaced.
OLD_CALLS = {
    "c": "(call_expression function: (identifier) @name @callee)",
    "cpp": """
        (call_expression function: (identifier) @name @callee)
        (call_expression function: (template_function name: (identifier) @name) @callee)
        (call_expression function: (qualified_identifier) @qualified @callee)
    """,
}
CORPUS = {
    "macros.c": (
        "#include <lib.h>\n#define HASH(x) hash_it(x)\n"
        "void f(void) { HASH(1); WRAP(call_me(2)); }\n"
    ),
    "split.c": (
        "#include <lib.h>\nvoid f(int a, int b) {\n#ifdef X\n  if (a) {\n#else\n"
        "  if (b) {\n#endif\n    first(a);\n  }\n  second(b);\n}\n"
        "void g(void) { third(); }\n"
    ),
    "knr.c": "#include <lib.h>\nint f(a, b) int a; char *b; { return g(a, b); }\n",
    "new.c": (
        "#include <lib.h>\nint f(void) { CTX *new = ctx_new(); "
        "int class = use(new); return done(class); }\n"
    ),
    "lambda.cpp": (
        "#include <lib.h>\nvoid f() { auto l = [&](int x) { return inner(x); }; "
        "l(1); outer([]{ deep(); }); }\n"
    ),
    "templates.cpp": (
        "#include <lib.h>\ntemplate <typename T> T make() { return build<T>(); }\n"
        "void f() { ns::call<int>(1); std::make_unique<A>(); ::top(); "
        "obj.method(); ptr->method(); }\n"
    ),
}


def old_calls(path: Path) -> set[tuple[int, str]]:
    plugin = load_plugin("cpp")
    data, tree, grammar = plugin.parse(path)
    query = plugin.grammars[grammar].query(OLD_CALLS[grammar])
    found: set[tuple[int, str]] = set()
    for capture in matches(query, tree.root_node):
        callee = capture["callee"][0]
        if "qualified" in capture:
            name = qualified_name(data, capture["qualified"][0])
        else:
            name = node_text(data, capture["name"][0])
        found.add((callee.start_point[0] + 1, name))
    return found


def corpus_files(directory: Path) -> list[Path]:
    fixtures = Path(__file__).parent / "fixtures" / "cpp"
    files = [p for p in sorted(fixtures.rglob("*")) if p.suffix in (".c", ".cpp")]
    for name, text in CORPUS.items():
        files.append(write(directory / name, text))
    return files


def test_every_call_the_query_finds_is_still_a_site(tmp_path: Path) -> None:
    # Names bound locally in the corpus, which are not catalog names, and
    # the functions that own_definitions.c and own_definitions.cpp define.
    local_names = {
        "l",
        "mbedtls_ecp_curve_info_from_name",
        "mbedtls_ecp_curve_info_from_grp_id",
        "RAND_bytes",
        "RAND_status",
    }
    for path in corpus_files(tmp_path):
        expected = {(line, n) for line, n in old_calls(path) if n not in local_names}
        modules = re.findall(r'#include [<"]([^>"]+)[>"]', path.read_text())
        if not modules:
            continue  # no catalog symbol can match
        catalog = Catalog()
        symbols = sorted({name for _, name in expected})
        catalog.add_symbols(
            {
                "library": "test",
                "version": 3,
                "modules": {m: {"version": "1", "symbols": symbols} for m in modules},
            },
            "test",
            check_schema=False,
        )
        sites = load_plugin("cpp").scan_file(local(path), catalog).sites
        found = {(s.location.start_line, s.target.name) for s in sites}
        assert expected <= found, path.name
