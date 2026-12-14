import copy
from pathlib import Path
from typing import Any

from java_catalog import JCA, scan_java
from kotlin_catalog import JCA_IMPORTS, in_function, scan_kotlin, scanned_sites
from test_java_arguments import ANDROID, KEYSTORE

from cryptogrep.cache import Cache
from cryptogrep.model import ArrayValue, Literal, LocalOrigin, SiteValue, SourceFile

ANDROID_IMPORTS = f"{JCA_IMPORTS}\nimport {KEYSTORE}.KeyProperties"


def arguments_of(
    tmp_path: Path, code: str, data: dict[str, Any] = JCA, suffix: str = ".getInstance"
) -> list[tuple[Any, ...]]:
    sites = scanned_sites(tmp_path, code, data)
    return [s.arguments for s in sites if s.target.name.endswith(suffix)]


def test_arguments_by_position(tmp_path: Path) -> None:
    code = in_function('Cipher.getInstance("AES/GCM/NoPadding", "BC")')
    assert arguments_of(tmp_path, code) == [
        (Literal("AES/GCM/NoPadding"), Literal("BC"))
    ]


def test_constant_argument(tmp_path: Path) -> None:
    code = in_function("val c: Cipher = make()\nc.init(Cipher.ENCRYPT_MODE, k)")
    sites = scanned_sites(tmp_path, code)
    mode = next(
        i for i, s in enumerate(sites) if s.target.name == "Cipher.ENCRYPT_MODE"
    )
    assert arguments_of(tmp_path, code, suffix=".init") == [(SiteValue(mode),)]


def test_construction_arguments(tmp_path: Path) -> None:
    code = in_function('SecretKeySpec(d, "AES")')
    sites = scanned_sites(tmp_path, code)
    assert [(s.target.name, s.arguments) for s in sites] == [
        ("SecretKeySpec", (None, Literal("AES")))
    ]


def test_setter_argument(tmp_path: Path) -> None:
    from test_kotlin_properties import builder_catalog

    code = in_function(
        "val b: Builder = make()\nb.keySize = 256\nb.keySize += 1", "import x.Builder"
    )
    sites = scanned_sites(tmp_path, code, builder_catalog())
    assert [(s.target.name, s.arguments) for s in sites[1:]] == [
        ("Builder.setKeySize", (Literal(256),)),
        ("Builder.setKeySize", ()),
    ]


def test_class_literal_argument(tmp_path: Path) -> None:
    code = in_function(
        'val kf = KeyFactory.getInstance("RSA")\n'
        "kf.getKeySpec(k, RSAPublicKeySpec::class.java).modulus\n"
        "kf.getKeySpec(k, java.security.spec.RSAPublicKeySpec::class.java)",
        JCA_IMPORTS + "\nimport java.security.spec.RSAPublicKeySpec",
    )
    sites = scanned_sites(tmp_path, code)
    assert [(s.text, s.target.name, s.arguments) for s in sites] == [
        ("KeyFactory.getInstance", "KeyFactory.getInstance", (Literal("RSA"),)),
        ("kf.getKeySpec", "KeyFactory.getKeySpec", (None, SiteValue(2))),
        ("RSAPublicKeySpec", "RSAPublicKeySpec", ()),
        (
            "kf.getKeySpec(k, RSAPublicKeySpec::class.java).modulus",
            "RSAPublicKeySpec.getModulus",
            (),
        ),
        ("kf.getKeySpec", "KeyFactory.getKeySpec", (None, SiteValue(5))),
        ("java.security.spec.RSAPublicKeySpec", "RSAPublicKeySpec", ()),
    ]


def test_concatenation_with_library_values(tmp_path: Path) -> None:
    code = (
        f"{ANDROID_IMPORTS}\n"
        "class M {\n"
        "  fun f() { Cipher.getInstance(CIPHER_TRANSFORMATION) }\n"
        "}\n"
        "private const val CIPHER_TRANSFORMATION = "
        'KeyProperties.KEY_ALGORITHM_AES + "/" +\n'
        '    KeyProperties.BLOCK_MODE_CBC + "/" + '
        "KeyProperties.ENCRYPTION_PADDING_PKCS7\n"
        "fun g() {\n"
        '  Cipher.getInstance("AES_" + KeyProperties.PURPOSE_ENCRYPT)\n'
        '  Cipher.getInstance(KeyProperties.UNKNOWN + "/GCM/NoPadding")\n'
        "}\n"
    )
    assert arguments_of(tmp_path, code, ANDROID) == [
        (Literal("AES/CBC/PKCS7Padding"),),
        (Literal("AES_1"),),
        (),
    ]


def test_template_with_library_values(tmp_path: Path) -> None:
    code = in_function(
        'Cipher.getInstance("${KeyProperties.KEY_ALGORITHM_AES}/'
        '${KeyProperties.BLOCK_MODE_CBC}/NoPadding")',
        ANDROID_IMPORTS,
    )
    assert arguments_of(tmp_path, code, ANDROID) == [(Literal("AES/CBC/NoPadding"),)]


def test_library_constant_alone_stays_a_site(tmp_path: Path) -> None:
    code = (
        f"{ANDROID_IMPORTS}\n"
        "fun f() { Cipher.getInstance(KeyProperties.KEY_ALGORITHM_AES); "
        "Cipher.getInstance(ALG) }\n"
        "const val ALG = KeyProperties.KEY_ALGORITHM_AES\n"
    )
    sites = scanned_sites(tmp_path, code, ANDROID)
    constants = {
        s.location.start_line: SiteValue(i)
        for i, s in enumerate(sites)
        if s.target.name.endswith("_AES")
    }
    # The first call passes the constant on line 5, the second through `ALG`
    # the one on line 6.
    assert arguments_of(tmp_path, code, ANDROID) == [
        (constants[5],),
        (constants[6],),
    ]


def test_flag_sets_are_not_read(tmp_path: Path) -> None:
    code = in_function(
        "Cipher.getInstance(KeyProperties.PURPOSE_ENCRYPT or "
        "KeyProperties.PURPOSE_ENCRYPT)",
        ANDROID_IMPORTS,
    )
    sites = scanned_sites(tmp_path, code, ANDROID)
    assert [(s.target.name, s.arguments) for s in sites] == [
        ("Cipher.getInstance", ()),
        ("KeyProperties.PURPOSE_ENCRYPT", ()),
        ("KeyProperties.PURPOSE_ENCRYPT", ()),
    ]


def varargs_catalog() -> dict[str, Any]:
    data = copy.deepcopy(ANDROID)
    module = data["modules"][KEYSTORE]
    module["symbols"] += ["Spec", "Spec.setDigests", "Spec.join"]
    module["types"]["Spec"] = []
    module["varargs"] = {"Spec.setDigests": 1, "Spec.join": 2}
    return data


def test_varargs_agree_with_java(tmp_path: Path) -> None:
    calls = [
        's.setDigests("SHA-1", KeyProperties.KEY_ALGORITHM_AES)',
        's.setDigests("SHA-1")',
        "s.setDigests()",
        's.join(1, "a", "b")',
        "s.join(1)",
        "s.setDigests(digests)",
    ]
    kotlin = in_function(
        "val s: Spec = make()\nval digests: Array<String> = make()\n"
        + "\n".join(calls),
        f"{ANDROID_IMPORTS}\nimport {KEYSTORE}.Spec",
    )
    java = (
        f"import javax.crypto.*;\nimport {KEYSTORE}.KeyProperties;\n"
        f"import {KEYSTORE}.Spec;\n"
        "class A { void f(Spec s, String[] digests) {\n"
        + "".join(f"{c};\n" for c in calls)
        + "} }\n"
    )
    data = varargs_catalog()
    kotlin_sites = scan_kotlin(tmp_path / "k", kotlin, data).sites
    java_sites = scan_java(tmp_path / "j", java, data).sites

    def calls_of(sites: list[Any]) -> list[tuple[Any, ...]]:
        constants = [i for i, s in enumerate(sites) if s.target.name.endswith("_AES")]
        return [
            tuple(
                ArrayValue(
                    tuple(
                        SiteValue(constants.index(i.site))
                        if isinstance(i, SiteValue)
                        else i
                        for i in a.items
                    )
                )
                if isinstance(a, ArrayValue)
                else a
                for a in s.arguments
            )
            for s in sites
            if s.target.name.startswith("Spec.")
        ]

    assert calls_of(kotlin_sites) == calls_of(java_sites)
    assert calls_of(kotlin_sites)[0] == (ArrayValue((Literal("SHA-1"), SiteValue(0))),)


def test_spread_is_unknown_and_ends_the_arguments(tmp_path: Path) -> None:
    code = in_function(
        'val s: Spec = make()\ns.setDigests(*digests)\ns.join(1, *a, "b")',
        f"{ANDROID_IMPORTS}\nimport {KEYSTORE}.Spec",
    )
    sites = scanned_sites(tmp_path, code, varargs_catalog())
    assert [s.arguments for s in sites if s.target.name.startswith("Spec.")] == [
        (),
        (Literal(1),),
    ]


def parameters_catalog() -> dict[str, Any]:
    data = copy.deepcopy(JCA)
    data["modules"]["x"] = {
        "version": "1",
        "symbols": ["F", "F.make"],
        "types": {"F": []},
        "parameters": {"F.make": ["name", "size"]},
    }
    return data


def test_named_argument_with_catalog_parameters(tmp_path: Path) -> None:
    code = in_function('F.make(size = 2, name = "a")', "import x.F")
    assert arguments_of(tmp_path, code, parameters_catalog(), ".make") == [
        (Literal("a"), Literal(2))
    ]


def test_named_argument_without_parameters_is_not_captured(tmp_path: Path) -> None:
    code = in_function('Cipher.getInstance(transformation = "AES")')
    assert arguments_of(tmp_path, code) == [()]


def test_trailing_lambda_has_no_value(tmp_path: Path) -> None:
    code = in_function('Cipher.getInstance("AES") { 1 }')
    assert arguments_of(tmp_path, code) == [(Literal("AES"),)]


def test_arguments_round_trip_the_cache(tmp_path: Path) -> None:
    code = in_function(
        'val c = Cipher.getInstance("AES")\nc.init(Cipher.ENCRYPT_MODE, k)'
    )
    sites = scan_kotlin(tmp_path, code).sites
    source = SourceFile(tmp_path / "A.kt", LocalOrigin())
    result = scan_kotlin(tmp_path, code)
    with Cache(tmp_path / "cache.db") as cache:
        cache.put(source, "key", result)
    with Cache(tmp_path / "cache.db") as cache:
        assert cache.get(source, "key") == sites
    assert any(s.arguments for s in sites) and any(s.receiver for s in sites)
