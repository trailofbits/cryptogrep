from pathlib import Path

from cryptogrep.languages import load_plugin
from cryptogrep.model import Definition, TypeRef

MODULE = "lib/a.h"


def definitions(tmp_path: Path, text: str, grammar: str = "c") -> list[Definition]:
    header = tmp_path / "include" / "lib" / "a.h"
    header.parent.mkdir(parents=True, exist_ok=True)
    header.write_text(text)
    return load_plugin("cpp").definitions(header, tmp_path, grammar)


def names(found: list[Definition]) -> list[str]:
    return [d.name for d in found]


def test_functions_with_their_result_types(tmp_path: Path) -> None:
    found = definitions(
        tmp_path,
        "typedef struct ctx_st CTX;\nCTX *ctx_new(void);\nint ctx_free(CTX *c);\n",
    )
    assert found == [
        Definition(MODULE, "CTX", is_type=True),
        Definition(MODULE, "ctx_new", returns=(TypeRef("", "CTX"),)),
        Definition(MODULE, "ctx_free"),
    ]


def test_function_returning_a_function_pointer(tmp_path: Path) -> None:
    found = definitions(tmp_path, "int (*get_closer(const M *m))(U *);\n")
    assert names(found) == ["get_closer"]


def test_attributes_do_not_hide_declarations(tmp_path: Path) -> None:
    found = definitions(
        tmp_path,
        "__attribute__((deprecated)) int f(void);\n"
        "int g(const char *fmt, ...) __attribute__((__format__(__printf__, 1, 2)));\n",
    )
    assert names(found) == ["f", "g"]


def test_static_inline_functions(tmp_path: Path) -> None:
    found = definitions(tmp_path, "static inline int h(void) { return 0; }\n")
    assert found == [Definition(MODULE, "h")]


def test_declarations_in_conditionals_and_extern_c(tmp_path: Path) -> None:
    found = definitions(
        tmp_path,
        '#ifdef __cplusplus\nextern "C" {\n#endif\n'
        "#ifndef NO_F\nint f(void);\n#else\nint g(void);\n#endif\n"
        "#ifdef __cplusplus\n}\n#endif\n",
    )
    assert names(found) == ["f", "g"]


def test_typedef_of_a_type_is_a_type_with_a_base(tmp_path: Path) -> None:
    found = definitions(tmp_path, "typedef struct a_st A;\ntypedef A B;\n")
    assert found == [
        Definition(MODULE, "A", is_type=True),
        Definition(MODULE, "B", is_type=True, bases=(TypeRef("", "A"),)),
    ]


def test_function_like_macros(tmp_path: Path) -> None:
    found = definitions(
        tmp_path, "#define CTX_create() ctx_new()\n#define F(a, b) g(a, b)\n"
    )
    assert found == [Definition(MODULE, "CTX_create"), Definition(MODULE, "F")]


def test_object_like_macros_naming_a_name_are_aliases(tmp_path: Path) -> None:
    found = definitions(
        tmp_path,
        "#define old_name new_name\n#define LIMIT 64\n#define GUARD_H\n"
        "#define X (1 << 2)\n",
    )
    assert found == [
        Definition(MODULE, "old_name", alias_of="new_name"),
        Definition(MODULE, "LIMIT", is_constant=True, value=64),
        Definition(MODULE, "X", is_constant=True),
    ]


def test_struct_fields_are_fields(tmp_path: Path) -> None:
    found = definitions(
        tmp_path, "typedef struct a_st A;\ntypedef struct { int rounds; A *a; } KEY;\n"
    )
    assert found == [
        Definition(MODULE, "A", is_type=True),
        Definition(MODULE, "KEY", is_type=True),
        Definition(MODULE, "KEY::rounds", is_field=True),
        Definition(MODULE, "KEY::a", is_field=True, value_type=TypeRef("", "A")),
    ]


def test_variables(tmp_path: Path) -> None:
    found = definitions(tmp_path, "typedef struct a_st A;\nextern A *default_a;\n")
    assert found[1] == Definition(MODULE, "default_a", value_type=TypeRef("", "A"))


def test_only_headers_have_definitions(tmp_path: Path) -> None:
    source = tmp_path / "a.c"
    source.write_text("int f(void) { return 0; }\n")
    assert load_plugin("cpp").definitions(source, tmp_path) == []


def cpp(tmp_path: Path, text: str) -> list[Definition]:
    return definitions(tmp_path, text, "cpp")


def test_qualified_names_from_namespaces(tmp_path: Path) -> None:
    found = cpp(
        tmp_path,
        "namespace A { namespace B { int f(); } }\n"
        "namespace A::C { inline namespace v1 { int g(); } }\n"
        "namespace { int hidden(); }\n"
        "int top();\n",
    )
    assert names(found) == ["A::B::f", "A::C::g", "top"]


HASH = """\
namespace Botan {
class HashFunction : public Buffered_Computation, private Hidden {
  public:
    static std::unique_ptr<HashFunction> create(std::string_view name);
    virtual void update(const uint8_t in[], size_t len) = 0;
    size_t size() const { return 0; }
    HashFunction();
    ~HashFunction();
    bool operator==(const HashFunction &other) const;
    Buffered_Computation *base;
    class Inner {};
  private:
    int secret_;
};
}
"""


def test_classes_with_public_members_and_bases(tmp_path: Path) -> None:
    assert cpp(tmp_path, HASH) == [
        Definition(
            MODULE,
            "Botan::HashFunction",
            is_type=True,
            bases=(TypeRef("", "Buffered_Computation"),),
        ),
        Definition(
            MODULE,
            "Botan::HashFunction::create",
            returns=(TypeRef("", "HashFunction"),),
        ),
        Definition(MODULE, "Botan::HashFunction::update"),
        Definition(MODULE, "Botan::HashFunction::size"),
        Definition(
            MODULE,
            "Botan::HashFunction::base",
            is_field=True,
            value_type=TypeRef("", "Buffered_Computation"),
        ),
        Definition(MODULE, "Botan::HashFunction::Inner", is_type=True),
    ]


def test_access_specifiers(tmp_path: Path) -> None:
    found = cpp(
        tmp_path,
        "class C { int hidden(); public: int shown(); protected: int p(); };\n"
        "struct S { int shown(); private: int hidden(); };\n"
        "class D : Base {};\nstruct E : Base {};\n",
    )
    assert found == [
        Definition(MODULE, "C", is_type=True),
        Definition(MODULE, "C::shown"),
        Definition(MODULE, "S", is_type=True),
        Definition(MODULE, "S::shown"),
        Definition(MODULE, "D", is_type=True),
        Definition(MODULE, "E", is_type=True, bases=(TypeRef("", "Base"),)),
    ]


def test_aliases_and_enums(tmp_path: Path) -> None:
    found = cpp(
        tmp_path,
        "namespace N {\nusing H = ::Botan::HashFunction;\ntypedef Other T;\n"
        "enum class E { a };\nenum F { b };\n"
        "class C { public: using Ptr = Other; };\n}\n",
    )
    assert found == [
        Definition(
            MODULE, "N::H", is_type=True, bases=(TypeRef("", "::Botan::HashFunction"),)
        ),
        Definition(MODULE, "N::T", is_type=True, bases=(TypeRef("", "Other"),)),
        Definition(MODULE, "N::E", is_type=True),
        Definition(MODULE, "N::E::a", is_constant=True),
        Definition(MODULE, "N::F", is_type=True),
        Definition(MODULE, "N::b", is_constant=True),
        Definition(MODULE, "N::C", is_type=True),
        Definition(MODULE, "N::C::Ptr", is_type=True, bases=(TypeRef("", "Other"),)),
    ]


def test_template_classes_are_types(tmp_path: Path) -> None:
    found = cpp(
        tmp_path,
        "template <typename T> class GCM : public Mode<T> { public: void x(); };\n"
        "template <typename T> T *make();\n",
    )
    assert found == [
        Definition(MODULE, "GCM", is_type=True, bases=(TypeRef("", "Mode"),)),
        Definition(MODULE, "GCM::x"),
        Definition(MODULE, "make", returns=(TypeRef("", "T"),)),
    ]


def test_out_of_class_definitions_in_headers(tmp_path: Path) -> None:
    found = cpp(tmp_path, "namespace N { inline int C::get() { return 0; } }\n")
    assert names(found) == ["N::C::get"]


def test_cpp_types_are_resolved_in_enclosing_scopes() -> None:
    plugin = load_plugin("cpp")
    types = {"A::B::X": "a.h", "A::X": "b.h", "X": "c.h", "A::Y": "d.h"}
    assert plugin.resolve_type("X", "A::B::f", types) == TypeRef("a.h", "A::B::X")
    assert plugin.resolve_type("Y", "A::B::f", types) == TypeRef("d.h", "A::Y")
    assert plugin.resolve_type("::X", "A::B::f", types) == TypeRef("c.h", "X")
    assert plugin.resolve_type("B::X", "A::f", types) == TypeRef("a.h", "A::B::X")
    assert plugin.resolve_type("Z", "A::f", types) is None


def test_object_like_macros_with_constant_values_are_constants(
    tmp_path: Path,
) -> None:
    found = definitions(
        tmp_path,
        "#define NID_sha256 672\n"
        "#define TLS1_VERSION 0x0301\n"
        '#define SN_sha256 "SHA256"\n'
        "#define NEGATIVE (-1)\n"
        "#define LONG 1L\n"
        "#define EXPRESSION (1 << 3)\n"
        "#define CALL f(1)\n"
        "#define EMPTY\n",
    )
    assert found == [
        Definition(MODULE, "NID_sha256", is_constant=True, value=672),
        Definition(MODULE, "TLS1_VERSION", is_constant=True, value=0x0301),
        Definition(MODULE, "SN_sha256", is_constant=True, value="SHA256"),
        Definition(MODULE, "NEGATIVE", is_constant=True, value=-1),
        Definition(MODULE, "LONG", is_constant=True, value=1),
        # An expression of constants has no value: it is not computed.
        Definition(MODULE, "EXPRESSION", is_constant=True),
    ]


def test_constants_written_as_casts_and_wide_strings(tmp_path: Path) -> None:
    found = definitions(
        tmp_path,
        "#define ALG ((psa_algorithm_t) 0x02000009)\n"
        "#define TYPE ((psa_key_type_t)0x2400)\n"
        "#define WORDS ((unsigned long) 7)\n"
        '#define WIDE L"AES"\n'
        '#define JOINED u"A" u"ES"\n',
    )
    assert found == [
        Definition(MODULE, "ALG", is_constant=True, value=0x02000009),
        Definition(MODULE, "TYPE", is_constant=True, value=0x2400),
        Definition(MODULE, "WORDS", is_constant=True, value=7),
        Definition(MODULE, "WIDE", is_constant=True, value="AES"),
        Definition(MODULE, "JOINED", is_constant=True, value="AES"),
    ]


def test_expressions_of_names_are_constants_of_those_names(tmp_path: Path) -> None:
    found = definitions(
        tmp_path,
        "#define C3 (C1|C2)\n"
        "#define ALG (ALG_CLASS_HASH | ALG_TYPE_ANY | ALG_SID_MD5)\n"
        "#define CAST ((key_t)(C1 << 16) | ~C2)\n"
        "#define PAREN (C1)\n"
        "#define CALL f(C1)\n"
        "#define ADJACENT C1 C2\n"
        '#define MIXED "a" C1\n',
    )
    assert found == [
        Definition(MODULE, "C3", is_constant=True, constant_of=("C1", "C2")),
        Definition(
            MODULE,
            "ALG",
            is_constant=True,
            constant_of=("ALG_CLASS_HASH", "ALG_TYPE_ANY", "ALG_SID_MD5"),
        ),
        Definition(MODULE, "CAST", is_constant=True, constant_of=("C1", "C2")),
        Definition(MODULE, "PAREN", is_constant=True, constant_of=("C1",)),
    ]


def test_enumerators_are_constants(tmp_path: Path) -> None:
    found = definitions(
        tmp_path,
        "typedef enum { MD_NONE = 0, MD_SHA256 = 9, MD_SHA512 } md_type_t;\n"
        "enum mode { MODE_ECB, MODE_CBC };\n"
        "enum { ANONYMOUS = 1 };\n",
    )
    assert found == [
        Definition(MODULE, "MD_NONE", is_constant=True),
        Definition(MODULE, "MD_SHA256", is_constant=True),
        Definition(MODULE, "MD_SHA512", is_constant=True),
        Definition(MODULE, "md_type_t", is_type=True),
        Definition(MODULE, "MODE_ECB", is_constant=True),
        Definition(MODULE, "MODE_CBC", is_constant=True),
        Definition(MODULE, "ANONYMOUS", is_constant=True),
    ]


def test_scoped_enumerators_are_qualified(tmp_path: Path) -> None:
    found = cpp(
        tmp_path,
        "namespace N {\nenum class E { A };\nenum U { B };\n"
        "struct S { enum K { C }; };\n}\n",
    )
    assert found == [
        Definition(MODULE, "N::E", is_type=True),
        Definition(MODULE, "N::E::A", is_constant=True),
        Definition(MODULE, "N::U", is_type=True),
        Definition(MODULE, "N::B", is_constant=True),
        Definition(MODULE, "N::S", is_type=True),
        Definition(MODULE, "N::S::K", is_type=True),
        Definition(MODULE, "N::S::C", is_constant=True),
    ]
