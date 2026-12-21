"""The C/C++ walker: which references in a file are usage sites."""

from pathlib import Path

import pytest

from cryptogrep.catalog import Catalog
from cryptogrep.languages import load_plugin
from cryptogrep.model import LocalOrigin, SourceFile, UsageSite

MODULE = "lib/a.h"


def catalog_of(symbols: list[str], **facts: object) -> Catalog:
    """A catalog declaring `symbols` in `lib/a.h`, with type facts."""
    catalog = Catalog()
    entry = {"version": "1", "symbols": symbols, **facts}
    catalog.add_symbols(
        {"library": "test", "version": 3, "modules": {MODULE: entry}},
        "test",
        check_schema=False,
    )
    return catalog


def ref(name: str) -> dict[str, str]:
    return {"module": MODULE, "name": name}


CATALOG = catalog_of(
    ["lib_hash", "lib_free", "lib_new", "LIB_MACRO"],
)


def scan(
    tmp_path: Path, text: str, catalog: Catalog = CATALOG, suffix: str = "c"
) -> list[UsageSite]:
    source = tmp_path / f"m.{suffix}"
    source.write_text(f"#include <lib/a.h>\n{text}")
    return (
        load_plugin("cpp").scan_file(SourceFile(source, LocalOrigin()), catalog).sites
    )


def sites(
    tmp_path: Path, text: str, catalog: Catalog = CATALOG, suffix: str = "c"
) -> list[tuple[str, str]]:
    return [(s.text, s.target.name) for s in scan(tmp_path, text, catalog, suffix)]


def in_function(body: str) -> str:
    return f"void f(void) {{\n{body}\n}}\n"


def test_calls_and_function_values(tmp_path: Path) -> None:
    text = in_function("lib_hash(); g(lib_free); int (*p)(void) = lib_hash;")
    assert sites(tmp_path, text) == [
        ("lib_hash", "lib_hash"),
        ("lib_free", "lib_free"),
        ("lib_hash", "lib_hash"),
    ]


def test_undeclared_calls_are_not_sites(tmp_path: Path) -> None:
    text = in_function('printf("x"); lib_hash();')
    assert sites(tmp_path, text) == [("lib_hash", "lib_hash")]


def test_locals_shadow_catalog_names_but_file_functions_do_not(
    tmp_path: Path,
) -> None:
    text = (
        "int lib_hash(void);\n"
        "void g(int lib_free) { lib_free; lib_hash(); "
        "{ int lib_hash = 0; lib_hash; } }\n"
    )
    assert sites(tmp_path, text) == [("lib_hash", "lib_hash")]


def test_block_scope_function_declarations_do_not_shadow_catalog_names(
    tmp_path: Path,
) -> None:
    # A function declared in a block is the external function of that name.
    text = in_function("int lib_hash(void); lib_hash(); { void lib_free(); }")
    assert sites(tmp_path, text) == [("lib_hash", "lib_hash")]
    assert sites(tmp_path, text, suffix="cpp") == [("lib_hash", "lib_hash")]


@pytest.mark.parametrize("suffix", ["c", "cpp", "m"])
@pytest.mark.parametrize("newline", [b"\n", b"\r\n"], ids=["LF", "CRLF"])
def test_preprocessor_conditions_are_not_uses(
    tmp_path: Path, suffix: str, newline: bytes
) -> None:
    text = (
        "#include <lib/a.h>\n"
        "#ifdef LIB_MACRO\n#endif\n#ifndef lib_new\n#endif\n"
        "#if defined(lib_hash) && LIB_MACRO(1)\n#elif lib_free\n#endif\n"
        # Feature tests wrapped in a macro.
        "#define HAVE_HASH (defined(lib_hash) && defined \\\n"
        "    lib_free && defined ( lib_new ))\n"
        "#define USE lib_new()\n"
        "#define MAYBE (defined(\\\n"
        "    lib_free \\\n"
        "    ) && lib_hash())\n"
    )
    source = tmp_path / f"m.{suffix}"
    source.write_bytes(text.encode().replace(b"\n", newline))
    result = load_plugin("cpp").scan_file(SourceFile(source, LocalOrigin()), CATALOG)
    assert [(s.text, s.target.name, s.location.start_line) for s in result.sites] == [
        ("lib_new", "lib_new", 11),
        ("lib_hash", "lib_hash", 14),
    ]


def test_code_in_preprocessor_branches_is_walked(tmp_path: Path) -> None:
    text = in_function(
        "#ifdef X\n  lib_hash();\n#elif Y\n  lib_free();\n#else\n  lib_new();\n#endif"
    )
    assert sites(tmp_path, text) == [
        ("lib_hash", "lib_hash"),
        ("lib_free", "lib_free"),
        ("lib_new", "lib_new"),
    ]


def test_calls_inside_error_nodes_are_reported(tmp_path: Path) -> None:
    text = (
        "void f(int a, int b) {\n#ifdef X\n  if (a) {\n#else\n  if (b) {\n#endif\n"
        "    lib_hash();\n  }\n}\n"
    )
    assert sites(tmp_path, text) == [("lib_hash", "lib_hash")]


def test_long_else_if_chains_and_operator_chains(tmp_path: Path) -> None:
    branches = " else ".join(f"if (x == {i}) ;" for i in range(3000))
    terms = " + ".join(["1"] * 5000)
    commas = ", ".join(["x"] * 5000)
    text = in_function(
        f"int x = 0;\n{branches}\nint s = {terms};\nx = ({commas});\nlib_hash();"
    )
    assert sites(tmp_path, text) == [("lib_hash", "lib_hash")]


DEPTH = 3000


@pytest.mark.parametrize(
    ("statement", "count"),
    [
        pytest.param(
            "g(" * DEPTH + "lib_hash()" + ")" * DEPTH + ";", 1, id="calls in arguments"
        ),
        pytest.param("lib_hash()" + "->n" * DEPTH + ";", 1, id="field chain"),
        pytest.param(
            "lib_hash()" + ".n(lib_free())" * DEPTH + ";", 1 + DEPTH, id="method chain"
        ),
        pytest.param(
            "lib_hash()" + "->n(lib_free())" * DEPTH + ";",
            1 + DEPTH,
            id="arrow method chain",
        ),
        pytest.param("x ? 1 : " * DEPTH + "lib_hash();", 1, id="conditionals"),
        pytest.param(
            "(" * DEPTH + "lib_hash()" + ")" * DEPTH + ";", 1, id="parentheses"
        ),
        pytest.param("!~-" * (DEPTH // 3) + "lib_hash();", 1, id="unary operators"),
        pytest.param("*&" * (DEPTH // 2) + "lib_hash();", 1, id="pointer operators"),
        pytest.param("(int)" * DEPTH + "lib_hash();", 1, id="casts"),
        pytest.param("x = " * DEPTH + "lib_hash();", 1, id="assignments"),
        pytest.param(
            "x[" * DEPTH + "lib_hash()" + "]" * DEPTH + ";", 1, id="subscripts"
        ),
        pytest.param(
            "int a[] = " + "{" * DEPTH + "lib_hash()" + "}" * DEPTH + ";",
            1,
            id="initializer lists",
        ),
        pytest.param("{" * DEPTH + "lib_hash();" + "}" * DEPTH, 1, id="blocks"),
        pytest.param("if (x) " * DEPTH + "lib_hash();", 1, id="ifs"),
        pytest.param(
            "#if A\n" + "#elif B\n" * DEPTH + "#else\nlib_hash();\n#endif",
            1,
            id="elifs",
        ),
    ],
)
@pytest.mark.parametrize("suffix", ["c", "cpp"])
def test_deeply_nested_code(
    tmp_path: Path, statement: str, count: int, suffix: str
) -> None:
    # Generated code nests expressions and blocks deeper than recursion allows.
    text = in_function(f"{statement}\nlib_new();")
    found = sites(tmp_path, text, suffix=suffix)
    assert found[-1] == ("lib_new", "lib_new")
    assert [t for _, t in found[:-1]] == ["lib_hash"] + ["lib_free"] * (count - 1)


def test_sites_in_c_and_cpp_files_match(tmp_path: Path) -> None:
    text = in_function("lib_hash(); g(lib_free); { int lib_new = 1; lib_new; }")
    c = sites(tmp_path, text)
    assert c == sites(tmp_path, text, suffix="cpp")
    assert c == [("lib_hash", "lib_hash"), ("lib_free", "lib_free")]


def test_no_sites_without_includes(tmp_path: Path) -> None:
    source = tmp_path / "m.c"
    source.write_text(in_function("lib_hash();"))
    found = load_plugin("cpp").scan_file(SourceFile(source, LocalOrigin()), CATALOG)
    assert found.sites == []


def test_labels_fields_and_designators_are_not_uses(tmp_path: Path) -> None:
    text = in_function(
        "lib_hash: goto lib_hash; s.lib_free = 1; p->lib_new = 2;\n"
        "struct t v = { .lib_free = 0 };"
    )
    assert sites(tmp_path, text) == []


def test_condition_declarations_and_template_argument_expressions(
    tmp_path: Path,
) -> None:
    text = (
        "void f() {\n  if (auto c = lib_new()) { lib_free(c); }\n"
        "  auto n = static_cast<decltype(lib_hash())>(1);\n}\n"
    )
    assert sites(tmp_path, text, suffix="cpp") == [
        ("lib_new", "lib_new"),
        ("lib_free", "lib_free"),
        ("lib_hash", "lib_hash"),
    ]


def test_function_pointer_variables_are_values(tmp_path: Path) -> None:
    text = in_function("int (*lib_hash)(void) = 0; lib_hash();")
    assert sites(tmp_path, text) == []


TYPES = catalog_of(
    [
        "CTX",
        "KEY",
        "ctx_new",
        "STACK_OF",
        "Botan::AES_128",
        "Botan::GCM",
        "Botan::HashFunction",
    ],
    types={
        "CTX": [],
        "KEY": [],
        "Botan::AES_128": [],
        "Botan::GCM": [],
        "Botan::HashFunction": [],
    },
    returns={"ctx_new": [ref("CTX")]},
)


def targets(
    tmp_path: Path, text: str, catalog: Catalog = TYPES, suffix: str = "c"
) -> list[str]:
    return [s.target.name for s in scan(tmp_path, text, catalog, suffix)]


def test_type_references_in_c_declarations(tmp_path: Path) -> None:
    text = in_function("CTX *c = ctx_new(); KEY k; const CTX *p; struct s { CTX *c; };")
    assert targets(tmp_path, text) == ["CTX", "ctx_new", "KEY", "CTX", "CTX"]


def test_type_references_in_c_signatures(tmp_path: Path) -> None:
    text = "CTX *mk(KEY *k, int n);\nCTX *mk(KEY *k, int n) { return 0; }\n"
    assert targets(tmp_path, text) == ["CTX", "KEY", "CTX", "KEY"]


def test_type_references_in_c_expressions(tmp_path: Path) -> None:
    text = in_function("(CTX *)p; sizeof(KEY); (KEY){0}; offsetof(KEY, f);")
    assert targets(tmp_path, text) == ["CTX", "KEY", "KEY", "KEY"]


def test_macro_type_specifiers(tmp_path: Path) -> None:
    text = in_function("STACK_OF(KEY) *chain;")
    assert targets(tmp_path, text) == ["STACK_OF", "KEY"]


def test_type_references_in_cpp(tmp_path: Path) -> None:
    text = (
        "void f() { Botan::AES_128 a; auto p = new Botan::AES_128(); "
        "std::unique_ptr<Botan::HashFunction> h; Botan::GCM<Botan::AES_128> g; "
        "std::vector<CTX*> v; }\n"
    )
    assert targets(tmp_path, text, suffix="cpp") == [
        "Botan::AES_128",
        "Botan::AES_128",
        "Botan::HashFunction",
        "Botan::GCM",
        "Botan::AES_128",
        "CTX",
    ]


def test_base_classes_and_casts_are_type_references(tmp_path: Path) -> None:
    text = (
        "class S : public Botan::HashFunction {};\n"
        "void f() { static_cast<CTX*>(p); "
        "dynamic_cast<Botan::HashFunction&>(*q); }\n"
    )
    assert targets(tmp_path, text, suffix="cpp") == [
        "Botan::HashFunction",
        "CTX",
        "Botan::HashFunction",
    ]


def test_template_arguments_of_calls_are_type_references(tmp_path: Path) -> None:
    text = "void f() { auto a = std::make_unique<Botan::AES_128>(); }\n"
    assert targets(tmp_path, text, suffix="cpp") == ["Botan::AES_128"]


def test_local_and_builtin_types_are_not_reported(tmp_path: Path) -> None:
    text = (
        "typedef struct mine Mine;\n"
        + in_function("Mine m; int i; size_t n; struct CTX *raw;")
        + "typedef int KEY;\nKEY shadowed;\n"
    )
    assert targets(tmp_path, text) == []


def test_typedefs_of_catalog_types_are_references(tmp_path: Path) -> None:
    text = "typedef CTX MyCtx;\nMyCtx *c;\n"
    assert targets(tmp_path, text) == ["CTX", "CTX"]


def test_calls_in_macro_bodies_are_reported_where_they_are_written(
    tmp_path: Path,
) -> None:
    text = (
        "#define HASH(x) lib_hash(x)\n"
        "#define STEP(d) do { \\\n    lib_free(d); \\\n  } while (0)\n"
        "#define MAKE lib_new()\n"
    )
    found = scan(tmp_path, text)
    assert [
        (s.text, s.location.start_line, s.location.start_column) for s in found
    ] == [("lib_hash", 2, 17), ("lib_free", 4, 5), ("lib_new", 6, 14)]


def test_macro_parameters_and_uses_are_not_expanded(tmp_path: Path) -> None:
    text = (
        "#define lib_hash my_hash\n#define USE(lib_free) lib_free(1)\n"
        + in_function("lib_hash();")
    )
    assert sites(tmp_path, text) == [("lib_hash", "lib_hash")]


def test_macro_bodies_in_cpp_files(tmp_path: Path) -> None:
    text = "#define NEW_KEY() new Botan::AES_128()\n"
    assert targets(tmp_path, text, suffix="cpp") == ["Botan::AES_128"]


NAMES = catalog_of(
    [
        "Botan::HashFunction",
        "Botan::HashFunction::create",
        "Botan::HashFunction::update",
        "Botan::AES_128",
        "Botan::SHA_256",
        "CryptoPP::SHA256",
    ],
    types={
        "Botan::HashFunction": [],
        "Botan::AES_128": [],
        "Botan::SHA_256": [ref("Botan::HashFunction")],
        "CryptoPP::SHA256": [],
    },
    returns={"Botan::HashFunction::create": [ref("Botan::HashFunction")]},
)


def cpp_targets(tmp_path: Path, text: str, catalog: Catalog = NAMES) -> list[str]:
    return targets(tmp_path, text, catalog, "cpp")


def test_namespace_alias(tmp_path: Path) -> None:
    text = 'namespace B = Botan;\nvoid f() { B::HashFunction::create("x"); }\n'
    assert cpp_targets(tmp_path, text) == ["Botan::HashFunction::create"]


def test_using_directive(tmp_path: Path) -> None:
    text = "using namespace CryptoPP;\nvoid f() { SHA256 h; }\n"
    assert cpp_targets(tmp_path, text) == ["CryptoPP::SHA256"]


def test_using_directive_is_scoped(tmp_path: Path) -> None:
    text = "void f() { using namespace CryptoPP; }\nvoid g() { SHA256 h; }\n"
    assert cpp_targets(tmp_path, text) == []


def test_using_declaration_and_aliases(tmp_path: Path) -> None:
    text = (
        "using Botan::HashFunction;\nusing A = Botan::AES_128;\n"
        "typedef Botan::AES_128 T;\n"
        'void f() { HashFunction::create("x"); A a; T t; }\n'
    )
    assert cpp_targets(tmp_path, text) == [
        "Botan::HashFunction",
        "Botan::AES_128",
        "Botan::AES_128",
        "Botan::HashFunction::create",
        "Botan::AES_128",
        "Botan::AES_128",
    ]


def test_code_inside_a_namespace_finds_its_names(tmp_path: Path) -> None:
    text = "namespace Botan { void f() { AES_128 a; } }\n"
    assert cpp_targets(tmp_path, text) == ["Botan::AES_128"]


def test_nested_and_inline_namespaces(tmp_path: Path) -> None:
    text = (
        "namespace Botan::detail { inline namespace v1 { void f() { AES_128 a; } } }\n"
    )
    assert cpp_targets(tmp_path, text) == ["Botan::AES_128"]


def test_global_qualifier(tmp_path: Path) -> None:
    text = "namespace Botan { void f() { ::AES_128 a; } }\n"
    assert cpp_targets(tmp_path, text) == []


def test_inherited_static_member(tmp_path: Path) -> None:
    text = 'void f() { Botan::SHA_256::create("x"); }\n'
    assert cpp_targets(tmp_path, text) == ["Botan::HashFunction::create"]


def test_function_declarations_in_a_namespace_are_its_catalog_names(
    tmp_path: Path,
) -> None:
    text = (
        "namespace Botan { HashFunction *create(); AES_128 *make(); "
        "void f() { create(); make(); } }\n"
    )
    catalog = catalog_of(["Botan::create"])
    assert cpp_targets(tmp_path, text, catalog) == ["Botan::create"]


def test_local_class_shadows_a_using_directive(tmp_path: Path) -> None:
    text = "using namespace CryptoPP;\nstruct SHA256 {};\nvoid f() { SHA256 h; }\n"
    assert cpp_targets(tmp_path, text) == []


TYPED = catalog_of(
    [
        "Botan::Buffered_Computation",
        "Botan::Buffered_Computation::update",
        "Botan::HashFunction",
        "Botan::HashFunction::create",
        "Botan::HashFunction::final",
        "Botan::HashFunction::reset",
        "Botan::AES_128",
        "Botan::AES_128::clear",
        "Botan::Config",
        "Botan::Config::cipher",
        "CryptoPP::StringSource",
        "CryptoPP::HexEncoder",
        "CryptoPP::HashFilter",
    ],
    types={
        "Botan::Buffered_Computation": [],
        "Botan::HashFunction": [ref("Botan::Buffered_Computation")],
        "Botan::AES_128": [],
        "Botan::Config": [],
        "CryptoPP::StringSource": [],
        "CryptoPP::HexEncoder": [],
        "CryptoPP::HashFilter": [],
    },
    returns={"Botan::HashFunction::create": [ref("Botan::HashFunction")]},
    fields={"Botan::Config::cipher": ref("Botan::AES_128")},
)


def typed(tmp_path: Path, text: str) -> list[tuple[str, str]]:
    return sites(tmp_path, text, TYPED, "cpp")


def test_auto_from_catalog_returns_and_inherited_methods(tmp_path: Path) -> None:
    text = (
        'void f() { auto h = Botan::HashFunction::create("SHA-256"); '
        "h->update(b, n); h->final(); }\n"
    )
    assert typed(tmp_path, text) == [
        ("Botan::HashFunction::create", "Botan::HashFunction::create"),
        ("h->update", "Botan::Buffered_Computation::update"),
        ("h->final", "Botan::HashFunction::final"),
    ]


def test_declarations_references_and_pointers(tmp_path: Path) -> None:
    text = (
        "void f(Botan::HashFunction& a, const Botan::HashFunction* b) "
        "{ a.update(x, 1); b->update(x, 1); }\n"
    )
    assert [t for _, t in typed(tmp_path, text)] == [
        "Botan::HashFunction",
        "Botan::HashFunction",
        "Botan::Buffered_Computation::update",
        "Botan::Buffered_Computation::update",
    ]


def test_smart_pointers(tmp_path: Path) -> None:
    text = (
        "void f() { std::unique_ptr<Botan::HashFunction> p = "
        'Botan::HashFunction::create("x"); p->update(x, 1); p.get()->final(); '
        "(*p).final(); }\n"
    )
    assert [t for _, t in typed(tmp_path, text)] == [
        "Botan::HashFunction",
        "Botan::HashFunction::create",
        "Botan::Buffered_Computation::update",
        "Botan::HashFunction::final",
        "Botan::HashFunction::final",
    ]


def test_smart_pointer_dot_calls_are_not_pointee_calls(tmp_path: Path) -> None:
    text = "void f() { std::unique_ptr<Botan::HashFunction> p; p.reset(); }\n"
    assert [t for _, t in typed(tmp_path, text)] == ["Botan::HashFunction"]


def test_make_unique(tmp_path: Path) -> None:
    text = "void f() { auto p = std::make_unique<Botan::AES_128>(); p->clear(); }\n"
    assert typed(tmp_path, text) == [
        ("Botan::AES_128", "Botan::AES_128"),
        ("p->clear", "Botan::AES_128::clear"),
    ]


def test_constructions_and_fields(tmp_path: Path) -> None:
    text = (
        "void f(Botan::Config c) { Botan::AES_128 a(c.cipher); a.clear(); "
        "Botan::AES_128{}.clear(); (new Botan::AES_128())->clear(); "
        "c.cipher.clear(); }\n"
    )
    assert [t for _, t in typed(tmp_path, text)] == [
        "Botan::Config",
        "Botan::AES_128",
        "Botan::Config::cipher",
        "Botan::AES_128::clear",
        "Botan::AES_128",
        "Botan::AES_128::clear",
        "Botan::AES_128",
        "Botan::AES_128::clear",
        "Botan::Config::cipher",
        "Botan::AES_128::clear",
    ]


def test_class_members_and_this(tmp_path: Path) -> None:
    text = (
        "class S { std::unique_ptr<Botan::HashFunction> h_; "
        "void run() { h_->final(); this->h_->final(); } };\n"
    )
    assert [t for _, t in typed(tmp_path, text)] == [
        "Botan::HashFunction",
        "Botan::HashFunction::final",
        "Botan::HashFunction::final",
    ]


def test_members_are_visible_in_methods_defined_before_them(tmp_path: Path) -> None:
    text = (
        "class S { void run() { h_->final(); } "
        "std::unique_ptr<Botan::HashFunction> h_; };\n"
    )
    assert [t for _, t in typed(tmp_path, text)] == [
        "Botan::HashFunction::final",
        "Botan::HashFunction",
    ]


def test_out_of_class_methods(tmp_path: Path) -> None:
    text = (
        "class S { Botan::HashFunction *h_; void run(); };\n"
        "void S::run() { h_->update(x, 1); }\n"
    )
    assert [t for _, t in typed(tmp_path, text)] == [
        "Botan::HashFunction",
        "Botan::Buffered_Computation::update",
    ]


def test_local_methods_and_their_results(tmp_path: Path) -> None:
    text = (
        "class S { public: Botan::AES_128 make(); };\n"
        "void f(S s) { s.make().clear(); }\n"
    )
    assert [t for _, t in typed(tmp_path, text)] == [
        "Botan::AES_128",
        "Botan::AES_128::clear",
    ]


def test_local_subclass_inherits_catalog_methods(tmp_path: Path) -> None:
    text = (
        "class Mine : public Botan::HashFunction {};\n"
        "void f(Mine& m) { m.update(x, 1); }\n"
    )
    assert [t for _, t in typed(tmp_path, text)] == [
        "Botan::HashFunction",
        "Botan::Buffered_Computation::update",
    ]


def test_unknown_receivers_are_not_reported(tmp_path: Path) -> None:
    text = "void f(Thing *t) { t->update(x, 1); }\n"
    assert typed(tmp_path, text) == []


def test_most_vexing_parse_constructs(tmp_path: Path) -> None:
    text = (
        "void f(std::string plain) { std::string out; "
        "CryptoPP::StringSource ss(plain, true, new CryptoPP::HashFilter(h, "
        "new CryptoPP::HexEncoder())); }\n"
    )
    assert [t for _, t in typed(tmp_path, text)] == [
        "CryptoPP::StringSource",
        "CryptoPP::HashFilter",
        "CryptoPP::HexEncoder",
    ]


def test_local_function_declarations_stay_declarations(tmp_path: Path) -> None:
    text = "void f() { int g(int, char); g(1, 'c'); }\n"
    assert typed(tmp_path, text) == []


def test_lambdas_see_the_enclosing_scope(tmp_path: Path) -> None:
    text = (
        'void f() { auto h = Botan::HashFunction::create("x"); '
        "auto l = [&](Botan::AES_128 &k) { h->final(); k.clear(); }; }\n"
    )
    assert [t for _, t in typed(tmp_path, text)] == [
        "Botan::HashFunction::create",
        "Botan::AES_128",
        "Botan::HashFunction::final",
        "Botan::AES_128::clear",
    ]


def test_class_members_inside_preprocessor_branches(tmp_path: Path) -> None:
    text = (
        "struct S {\n#ifdef X\n  std::unique_ptr<Botan::HashFunction> h_;\n"
        "#else\n  Botan::AES_128 k_;\n#endif\n"
        "  void m() { h_->final(); k_.clear(); }\n};\n"
    )
    assert [t for _, t in typed(tmp_path, text)] == [
        "Botan::HashFunction",
        "Botan::AES_128",
        "Botan::HashFunction::final",
        "Botan::AES_128::clear",
    ]


def test_out_of_class_methods_qualified_from_outside_the_namespace(
    tmp_path: Path,
) -> None:
    text = (
        "namespace app { class S { Botan::HashFunction *h_; void run(); }; }\n"
        "void app::S::run() { h_->final(); }\n"
        "namespace a = app;\nvoid a::S::stop() { this->h_->final(); }\n"
    )
    assert [t for _, t in typed(tmp_path, text)] == [
        "Botan::HashFunction",
        "Botan::HashFunction::final",
        "Botan::HashFunction::final",
    ]


def test_unqualified_calls_of_inherited_methods(tmp_path: Path) -> None:
    text = (
        "struct B : Botan::HashFunction {};\n"
        "struct S : B { void m() { update(x, 1); final(); g(); } };\n"
    )
    assert [t for _, t in typed(tmp_path, text)] == [
        "Botan::HashFunction",
        "Botan::Buffered_Computation::update",
        "Botan::HashFunction::final",
    ]


def test_conditional_and_subscript_receivers(tmp_path: Path) -> None:
    text = (
        'void f(bool c) { auto h = c ? Botan::HashFunction::create("x") : nullptr; '
        "h->final(); Botan::AES_128 k[2]; k[1].clear(); }\n"
    )
    assert [t for _, t in typed(tmp_path, text)] == [
        "Botan::HashFunction::create",
        "Botan::HashFunction::final",
        "Botan::AES_128",
        "Botan::AES_128::clear",
    ]
