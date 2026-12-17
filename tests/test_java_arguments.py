import json
from pathlib import Path
from typing import Any

from java_catalog import JCA, in_method, scan_java, scanned_sites

from cryptogrep.cache import Cache
from cryptogrep.model import (
    Argument,
    ArrayValue,
    Literal,
    LocalOrigin,
    SiteValue,
    SourceFile,
)

IMPORTS = (
    "import javax.crypto.*;\nimport javax.crypto.spec.*;\nimport java.security.*;\n"
)


def arguments(tmp_path: Path, code: str, name: str) -> tuple[Argument | None, ...]:
    """The arguments of the last site of `name`."""
    sites = [
        s for s in scanned_sites(tmp_path, IMPORTS + code) if s.target.name == name
    ]
    return sites[-1].arguments


def test_arguments_by_position(tmp_path: Path) -> None:
    code = in_method('Cipher.getInstance("AES/GCM/NoPadding", "BC");')
    assert arguments(tmp_path, code, "Cipher.getInstance") == (
        Literal("AES/GCM/NoPadding"),
        Literal("BC"),
    )


def test_constant_field(tmp_path: Path) -> None:
    code = (
        "class A {\n"
        '  private static final String ALG = "AES/ECB/PKCS5Padding";\n'
        "  void f() { Cipher.getInstance(ALG); Cipher.getInstance(A.ALG);\n"
        "    Cipher.getInstance(this.ALG); Cipher.getInstance(LATER);\n"
        "    Cipher.getInstance(I.NAME); }\n"
        '  static final String LATER = "DES";\n'
        "}\n"
        'interface I { String NAME = "RC4"; }\n'
    )
    sites = scanned_sites(tmp_path, IMPORTS + code)
    assert [s.arguments for s in sites] == [
        (Literal("AES/ECB/PKCS5Padding"),),
        (Literal("AES/ECB/PKCS5Padding"),),
        (Literal("AES/ECB/PKCS5Padding"),),
        (Literal("DES"),),
        (Literal("RC4"),),
    ]


def test_constant_concatenation(tmp_path: Path) -> None:
    code = (
        "class A {\n"
        '  static final String MODE = "GCM";\n'
        '  static final String T = "AES/" + MODE + "/NoPadding";\n'
        "  void f(String x) { Cipher.getInstance(T);\n"
        '    Cipher.getInstance("AES_" + 256);\n'
        '    Cipher.getInstance("a" + x); Cipher.getInstance(1 + 2 + "a");\n'
        '    Cipher.getInstance(("AES/" + MODE) + "/NoPadding"); }\n'
        "}\n"
    )
    sites = scanned_sites(tmp_path, IMPORTS + code)
    assert [s.arguments for s in sites] == [
        (Literal("AES/GCM/NoPadding"),),
        (Literal("AES_256"),),
        (),
        (Literal("3a"),),
        (Literal("AES/GCM/NoPadding"),),
    ]


def test_chars_join_as_their_character(tmp_path: Path) -> None:
    # Java joins a char with a string as its character, but adds a char to
    # a number or another char before a string joins them.
    code = (
        "class A {\n"
        '  static final String T = "AES" + \'/\' + "GCM/NoPadding";\n'
        "  void f() { Cipher.getInstance(T);\n"
        '    Cipher.getInstance("AES" + \'/\' + "GCM" + \'/\' + "NoPadding");\n'
        "    Cipher.getInstance('A' + \"ES\");\n"
        "    Cipher.getInstance('A' + 'E' + \"S\");\n"
        "    Cipher.getInstance('A' + 1 + \"\"); }\n"
        "}\n"
    )
    sites = scanned_sites(tmp_path, IMPORTS + code)
    assert [s.arguments for s in sites] == [
        (Literal("AES/GCM/NoPadding"),),
        (Literal("AES/GCM/NoPadding"),),
        (Literal("AES"),),
        (),
        (),
    ]


def test_bracketed_numbers_are_not_joined_as_text(tmp_path: Path) -> None:
    # Java adds the numbers in brackets ("AES_20/GCM/NoPadding"); joining them
    # as text would give "AES_128/GCM/NoPadding".
    code = (
        "class A {\n"
        "  static final int BITS = 12;\n"
        '  static final String T = "AES_" + (BITS + 8) + "/GCM/NoPadding";\n'
        '  static final String H = "SHA-" + (100 + 156);\n'
        '  void f() { Cipher.getInstance("AES_" + (BITS + 8) + "/GCM/NoPadding");\n'
        '    MessageDigest.getInstance("SHA-" + (100 + 156));\n'
        "    Cipher.getInstance(T); MessageDigest.getInstance(H);\n"
        '    Cipher.getInstance("AES/" + ("GCM" + "/NoPadding")); }\n'
        "}\n"
    )
    sites = scanned_sites(tmp_path, IMPORTS + code)
    assert [s.arguments for s in sites] == [
        (Literal("AES_20/GCM/NoPadding"),),
        (Literal("SHA-256"),),
        (Literal("AES_20/GCM/NoPadding"),),
        (Literal("SHA-256"),),
        (Literal("AES/GCM/NoPadding"),),
    ]


def test_inherited_constant_hides_outer_constant(tmp_path: Path) -> None:
    # Java looks in a class and its bases before the enclosing class.
    code = (
        'class Base { static final String ALG = "SHA-256"; }\n'
        'class Outer { static final String ALG = "MD5";\n'
        "  class Inner extends Base {\n"
        "    static final String COPY = ALG;\n"
        "    void f() { MessageDigest.getInstance(ALG);\n"
        "      MessageDigest.getInstance(COPY); } } }\n"
    )
    sites = scanned_sites(tmp_path, IMPORTS + code)
    assert [s.arguments for s in sites] == [
        (Literal("SHA-256"),),
        (Literal("SHA-256"),),
    ]


def test_inherited_constant_by_plain_name(tmp_path: Path) -> None:
    code = (
        'interface Algs { String T = "AES/GCM/NoPadding"; }\n'
        "class Impl implements Algs {\n"
        '  static final String U = T + "!";\n'
        "  void f() { Cipher.getInstance(T); Cipher.getInstance(U); } }\n"
    )
    sites = scanned_sites(tmp_path, IMPORTS + code)
    assert [s.arguments for s in sites] == [
        (Literal("AES/GCM/NoPadding"),),
        (Literal("AES/GCM/NoPadding!"),),
    ]


def test_non_final_field_is_unknown(tmp_path: Path) -> None:
    code = 'class A { String alg = "AES"; void f() { Cipher.getInstance(alg); } }'
    assert arguments(tmp_path, code, "Cipher.getInstance") == ()


def test_local_initialised_once(tmp_path: Path) -> None:
    once = 'String alg = "AES";\nCipher.getInstance(alg);'
    assert arguments(tmp_path, in_method(once), "Cipher.getInstance") == (
        Literal("AES"),
    )
    for change in ('alg = "DES";', "alg += 1;", 'Runnable r = () -> { alg = "x"; };'):
        code = in_method(f'String alg = "AES";\nCipher.getInstance(alg);\n{change}')
        assert arguments(tmp_path, code, "Cipher.getInstance") == (Literal("AES"),)


def test_parameters_are_unknown(tmp_path: Path) -> None:
    code = "class A { void f(String alg) { Cipher.getInstance(alg); } }"
    assert arguments(tmp_path, code, "Cipher.getInstance") == ()


def test_receiver_site(tmp_path: Path) -> None:
    code = in_method('Cipher c = Cipher.getInstance("AES");\nc.doFinal(d);')
    sites = scanned_sites(tmp_path, IMPORTS + code)
    assert [s.target.name for s in sites] == [
        "Cipher",
        "Cipher.getInstance",
        "Cipher.doFinal",
    ]
    assert sites[2].receiver == SiteValue(1)


def test_constant_argument(tmp_path: Path) -> None:
    code = in_method("Cipher c = null;\nc.init(Cipher.ENCRYPT_MODE, k);")
    sites = scanned_sites(tmp_path, IMPORTS + code)
    assert [s.target.name for s in sites] == [
        "Cipher",
        "Cipher.init",
        "Cipher.ENCRYPT_MODE",
    ]
    assert sites[1].arguments == (SiteValue(2),)
    static = "import static javax.crypto.Cipher.*;\n" + in_method(
        "Cipher c = null;\nc.init(ENCRYPT_MODE, k);"
    )
    assert arguments(tmp_path, static, "Cipher.init") == (SiteValue(2),)


def test_construction_arguments(tmp_path: Path) -> None:
    code = in_method('new SecretKeySpec(key, "AES");\nnew GCMParameterSpec(128, iv);')
    sites = scanned_sites(tmp_path, IMPORTS + code)
    assert [(s.target.name, s.arguments, s.construction) for s in sites] == [
        ("SecretKeySpec", (None, Literal("AES")), True),
        ("GCMParameterSpec", (Literal(128),), True),
    ]


def test_class_literal_argument(tmp_path: Path) -> None:
    code = in_method(
        "KeyFactory kf = null;\nkf.getKeySpec(k, RSAPublicKeySpec.class);",
        "import java.security.spec.*;",
    )
    sites = scanned_sites(tmp_path, IMPORTS + code)
    assert [s.target.name for s in sites] == [
        "KeyFactory",
        "KeyFactory.getKeySpec",
        "RSAPublicKeySpec",
    ]
    assert sites[1].arguments == (None, SiteValue(2))


def test_string_array_is_not_captured(tmp_path: Path) -> None:
    code = in_method('Cipher.getInstance(new String[] {"TLSv1"});')
    assert arguments(tmp_path, code, "Cipher.getInstance") == ()


def test_text_block_is_not_known(tmp_path: Path) -> None:
    code = in_method('Cipher.getInstance("""\n    AES""");')
    assert arguments(tmp_path, code, "Cipher.getInstance") == ()


def test_parentheses_and_casts_keep_values(tmp_path: Path) -> None:
    code = in_method('Cipher.getInstance((String) ("AES"));')
    assert arguments(tmp_path, code, "Cipher.getInstance") == (Literal("AES"),)


def test_arguments_round_trip_the_cache(tmp_path: Path) -> None:
    code = IMPORTS + in_method(
        'Cipher c = Cipher.getInstance("AES");\nc.init(Cipher.ENCRYPT_MODE, k);'
    )
    sites = scan_java(tmp_path, code).sites
    source = SourceFile(tmp_path / "A.java", LocalOrigin())
    result = scan_java(tmp_path, code)
    with Cache(tmp_path / "cache.db") as cache:
        cache.put(source, "key", result)
    with Cache(tmp_path / "cache.db") as cache:
        assert cache.get(source, "key") == sites
    assert any(s.arguments for s in sites) and any(s.receiver for s in sites)


KEYSTORE = "android.security.keystore"
ANDROID: dict[str, Any] = {
    **JCA,
    "modules": {
        **JCA["modules"],
        KEYSTORE: {
            "version": "1",
            "symbols": [
                "KeyProperties",
                "KeyProperties.KEY_ALGORITHM_AES",
                "KeyProperties.BLOCK_MODE_CBC",
                "KeyProperties.ENCRYPTION_PADDING_PKCS7",
                "KeyProperties.PURPOSE_ENCRYPT",
                "KeyProperties.UNKNOWN",
            ],
            "types": {"KeyProperties": []},
            "values": {
                "KeyProperties.KEY_ALGORITHM_AES": "AES",
                "KeyProperties.BLOCK_MODE_CBC": "CBC",
                "KeyProperties.ENCRYPTION_PADDING_PKCS7": "PKCS7Padding",
                "KeyProperties.PURPOSE_ENCRYPT": 1,
            },
        },
    },
}
ANDROID_IMPORTS = IMPORTS + f"import {KEYSTORE}.KeyProperties;\n"


def android_arguments(tmp_path: Path, code: str) -> list[tuple[Argument | None, ...]]:
    """The arguments of every `getInstance` site."""
    sites = scan_java(tmp_path, ANDROID_IMPORTS + code, ANDROID).sites
    return [s.arguments for s in sites if s.target.name.endswith(".getInstance")]


def test_library_constants_in_concatenation(tmp_path: Path) -> None:
    code = in_method(
        'Cipher.getInstance(KeyProperties.KEY_ALGORITHM_AES + "/"\n'
        '    + KeyProperties.BLOCK_MODE_CBC + "/" + '
        "KeyProperties.ENCRYPTION_PADDING_PKCS7);\n"
        "Cipher.getInstance(android.security.keystore.KeyProperties"
        '.KEY_ALGORITHM_AES + "/GCM/NoPadding");\n'
        'Cipher.getInstance("AES_" + KeyProperties.PURPOSE_ENCRYPT);\n'
        'Cipher.getInstance(KeyProperties.UNKNOWN + "/GCM/NoPadding");'
    )
    assert android_arguments(tmp_path, code) == [
        (Literal("AES/CBC/PKCS7Padding"),),
        (Literal("AES/GCM/NoPadding"),),
        (Literal("AES_1"),),
        (),
    ]


def test_library_constants_in_constant_fields(tmp_path: Path) -> None:
    code = (
        "import static android.security.keystore.KeyProperties.BLOCK_MODE_CBC;\n"
        "class A {\n"
        "  static final String T = KeyProperties.KEY_ALGORITHM_AES + "
        '"/GCM/NoPadding";\n'
        "  static final String U = android.security.keystore.KeyProperties"
        '.KEY_ALGORITHM_AES + "/" + BLOCK_MODE_CBC + "/NoPadding";\n'
        "  void f() { Cipher.getInstance(T); Cipher.getInstance(U); }\n"
        "}\n"
    )
    assert android_arguments(tmp_path, code) == [
        (Literal("AES/GCM/NoPadding"),),
        (Literal("AES/CBC/NoPadding"),),
    ]


def test_library_constant_alone_stays_a_site(tmp_path: Path) -> None:
    code = in_method("Cipher.getInstance(KeyProperties.KEY_ALGORITHM_AES);")
    sites = scan_java(tmp_path, ANDROID_IMPORTS + code, ANDROID).sites
    assert [s.target.name for s in sites] == [
        "Cipher.getInstance",
        "KeyProperties.KEY_ALGORITHM_AES",
    ]
    assert sites[0].arguments == (SiteValue(1),)


def test_constant_field_copying_a_library_constant(tmp_path: Path) -> None:
    # A field that copies a library constant has its value where strings
    # are joined, and is the constant's site where it stands alone.
    code = (
        "class A {\n"
        '  void f() { Cipher.getInstance(ALG + "/GCM/NoPadding");\n'
        "    Cipher.getInstance(T); Cipher.getInstance(ALG);\n"
        "    Cipher.getInstance(COPY); Cipher.getInstance(A.ALG); }\n"
        "  static final String ALG = KeyProperties.KEY_ALGORITHM_AES;\n"
        '  static final String T = ALG + "/GCM/NoPadding";\n'
        "  static final String COPY = ALG;\n"
        "}\n"
    )
    sites = scan_java(tmp_path, ANDROID_IMPORTS + code, ANDROID).sites
    constant = [i for i, s in enumerate(sites) if s.target.name.endswith("_AES")]
    assert len(constant) == 1
    assert [s.arguments for s in sites if s.target.name == "Cipher.getInstance"] == [
        (Literal("AES/GCM/NoPadding"),),
        (Literal("AES/GCM/NoPadding"),),
        (SiteValue(constant[0]),),
        (SiteValue(constant[0]),),
        (SiteValue(constant[0]),),
    ]


def test_varargs_values_are_one_list(tmp_path: Path) -> None:
    data = json.loads(json.dumps(ANDROID))
    data["modules"][KEYSTORE]["symbols"] += ["Spec", "Spec.setDigests", "Spec.join"]
    data["modules"][KEYSTORE]["types"]["Spec"] = []
    data["modules"][KEYSTORE]["varargs"] = {"Spec.setDigests": 1, "Spec.join": 2}
    code = in_method(
        "Spec s = null;\n"
        's.setDigests("SHA-1", KeyProperties.KEY_ALGORITHM_AES);\n'
        's.setDigests("SHA-1");\n'
        "s.setDigests();\n"
        's.join(1, "a", "b");\n'
        "s.join(1);\n"
        's.setDigests(new String[] {"SHA-1", KeyProperties.KEY_ALGORITHM_AES});\n'
        "String[] digests = null;\n"
        "s.setDigests(digests);\n"
        's.join(1, new String[] {"a"});',
        f"import {KEYSTORE}.Spec;",
    )
    sites = scan_java(tmp_path, ANDROID_IMPORTS + code, data).sites
    calls = [s.arguments for s in sites if s.target.name.startswith("Spec.")]
    first, second = [i for i, s in enumerate(sites) if s.target.name.endswith("_AES")]
    assert calls == [
        (ArrayValue((Literal("SHA-1"), SiteValue(first))),),
        (ArrayValue((Literal("SHA-1"),)),),
        (),
        (Literal(1), ArrayValue((Literal("a"), Literal("b")))),
        (Literal(1),),
        # An array passed as the variable-length parameter is its list; an
        # unknown value there may be an array, so it stays unknown.
        (ArrayValue((Literal("SHA-1"), SiteValue(second))),),
        (),
        (Literal(1), ArrayValue((Literal("a"),))),
    ]


def test_byte_cast_before_concatenation(tmp_path: Path) -> None:
    code = in_method('Cipher.getInstance("SHA-" + (byte) 256);')
    assert arguments(tmp_path, code, "Cipher.getInstance") == (Literal("SHA-0"),)
