from pathlib import Path

from javascript_catalog import scan_js, scanned_sites

from cryptogrep.cache import Cache
from cryptogrep.model import (
    MAX_ITEMS,
    MAX_PROPERTIES,
    Argument,
    ArrayValue,
    Literal,
    LocalOrigin,
    ObjectValue,
    SiteValue,
    SourceFile,
)

IMPORT = (
    'import * as crypto from "crypto";\n'
    'import { createHash, createCipheriv } from "crypto";\n'
)


def arguments(
    tmp_path: Path, code: str, name: str, file: str = "a.ts"
) -> list[tuple[Argument | None, ...]]:
    """The arguments of each site of `name`."""
    return [
        s.arguments
        for s in scanned_sites(tmp_path, IMPORT + code, name=file)
        if s.target.name == name
    ]


def test_literal_arguments(tmp_path: Path) -> None:
    code = (
        'createCipheriv("aes-256-gcm", k, iv);\n'
        "createCipheriv('aes-128-ecb', k, null);\n"
        "createCipheriv(`des-ede3-cbc`, k, iv);\n"
        "createCipheriv(`aes-${n}-cbc`, k, iv);\n"
        "createCipheriv(alg, 16, -1);\n"
    )
    assert arguments(tmp_path, code, "createCipheriv") == [
        (Literal("aes-256-gcm"),),
        (Literal("aes-128-ecb"),),
        (Literal("des-ede3-cbc"),),
        (),
        (None, Literal(16), Literal(-1)),
    ]


def test_concatenation(tmp_path: Path) -> None:
    code = (
        'createHash("sha" + "256");\n'
        'createHash("sha" + 256);\n'
        "const n = 512;\n"
        'createHash("sha" + n);\n'
        'createHash(1 + 2 + "a");\n'
        'createHash("sha" + x);\n'
        'createHash(`sha${"256"}`);\n'
    )
    assert arguments(tmp_path, code, "createHash") == [
        (Literal("sha256"),),
        (Literal("sha256"),),
        (Literal("sha512"),),
        (),
        (),
        (),
    ]


def test_booleans_and_null_are_not_known(tmp_path: Path) -> None:
    code = "createCipheriv(true, false, null);\ncreateCipheriv(undefined, 1.5, NaN);\n"
    assert arguments(tmp_path, code, "createCipheriv") == [(), ()]


def test_constants_and_variables(tmp_path: Path) -> None:
    code = (
        'const A = "md5";\ncreateHash(A);\n'
        'let b = "sha1";\ncreateHash(b);\nb = "sha256";\ncreateHash(b);\n'
        'let c = "sha1";\nif (x) { c = "sha256"; }\ncreateHash(c);\n'
        'var d = "sha1";\nfunction reset() { d = "md5"; }\ncreateHash(d);\n'
        'let e = "sha1";\nfor (const x of xs) { createHash(e); e = "md5"; }\n'
    )
    assert arguments(tmp_path, code, "createHash") == [
        (Literal("md5"),),
        (Literal("sha1"),),
        (Literal("sha256"),),
        (),
        (),
        (),
    ]


def test_module_level_const_in_function(tmp_path: Path) -> None:
    code = (
        'const ALG = "aes-256-gcm";\n'
        "function f(k, iv) { return createCipheriv(ALG, k, iv); }\n"
        "const g = (k, iv) => createCipheriv(ALG, k, iv);\n"
    )
    assert arguments(tmp_path, code, "createCipheriv") == [
        (Literal("aes-256-gcm"),),
        (Literal("aes-256-gcm"),),
    ]


def test_receiver_site(tmp_path: Path) -> None:
    code = 'const h = createHash("md5");\nh.update(d);\n'
    sites = scanned_sites(tmp_path, IMPORT + code)
    assert [s.target.name for s in sites] == ["createHash", "Hash.update"]
    assert sites[1].receiver == SiteValue(0)


def test_constant_argument(tmp_path: Path) -> None:
    code = "crypto.publicEncrypt(k, crypto.constants.RSA_PKCS1_PADDING);\n"
    sites = scanned_sites(tmp_path, IMPORT + code)
    assert [s.target.name for s in sites] == [
        "publicEncrypt",
        "constants.RSA_PKCS1_PADDING",
    ]
    assert sites[0].arguments == (None, SiteValue(1))


def test_arguments_after_a_spread_are_not_known(tmp_path: Path) -> None:
    code = 'createCipheriv(...a, "x");\ncreateCipheriv("aes-256-gcm", ...a);\n'
    assert arguments(tmp_path, code, "createCipheriv") == [
        (),
        (Literal("aes-256-gcm"),),
    ]


def test_arguments_round_trip_the_cache(tmp_path: Path) -> None:
    code = IMPORT + 'const h = createHash("md5");\nh.update(d);\n'
    result = scan_js(tmp_path, code)
    source = SourceFile(tmp_path / "a.ts", LocalOrigin())
    with Cache(tmp_path / "cache.db") as cache:
        cache.put(source, "key", result)
    with Cache(tmp_path / "cache.db") as cache:
        assert cache.get(source, "key") == result.sites
    assert any(s.arguments for s in result.sites)
    assert any(s.receiver for s in result.sites)


def test_object_literal_argument(tmp_path: Path) -> None:
    code = (
        "crypto.subtle.generateKey("
        '{ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);\n'
    )
    assert arguments(tmp_path, code, "SubtleCrypto.generateKey") == [
        (
            ObjectValue((("name", Literal("AES-GCM")), ("length", Literal(256)))),
            None,
            ArrayValue((Literal("encrypt"), Literal("decrypt"))),
        )
    ]


def test_nested_object(tmp_path: Path) -> None:
    code = (
        'crypto.subtle.importKey("raw", k, '
        '{ name: "HMAC", hash: { name: "SHA-256" } });\n'
    )
    assert arguments(tmp_path, code, "SubtleCrypto.importKey") == [
        (
            Literal("raw"),
            None,
            ObjectValue(
                (
                    ("name", Literal("HMAC")),
                    ("hash", ObjectValue((("name", Literal("SHA-256")),))),
                )
            ),
        )
    ]


def test_shorthand_and_unknown_values(tmp_path: Path) -> None:
    code = (
        'const tag = 128;\ncrypto.subtle.encrypt({ name: "AES-GCM", iv, tagLength: tag'
        ", additionalData: f() }, k, d);\n"
    )
    assert arguments(tmp_path, code, "SubtleCrypto.encrypt") == [
        (
            ObjectValue(
                (
                    ("name", Literal("AES-GCM")),
                    ("iv", None),
                    ("tagLength", Literal(128)),
                    ("additionalData", None),
                )
            ),
        )
    ]


def test_spread_drops_earlier_properties(tmp_path: Path) -> None:
    code = 'crypto.subtle.generateKey({ name: "A", ...o, length: 128 }, true, u);\n'
    assert arguments(tmp_path, code, "SubtleCrypto.generateKey") == [
        (ObjectValue((("length", Literal(128)),)),)
    ]


def test_computed_keys_and_methods_are_left_out(tmp_path: Path) -> None:
    code = (
        'crypto.subtle.generateKey({ [k]: "A", m() {}, get g() { return 1; }, '
        '"name": "x", 1: "y", 0x10: "z" }, true, u);\n'
    )
    assert arguments(tmp_path, code, "SubtleCrypto.generateKey") == [
        (
            ObjectValue(
                (("name", Literal("x")), ("1", Literal("y")), ("16", Literal("z")))
            ),
        )
    ]


def test_repeated_property_keeps_the_last(tmp_path: Path) -> None:
    code = 'crypto.subtle.digest({ name: "SHA-1", name: "SHA-256" }, d);\n'
    assert arguments(tmp_path, code, "SubtleCrypto.digest") == [
        (ObjectValue((("name", Literal("SHA-256")),)),)
    ]


def test_const_object_carried(tmp_path: Path) -> None:
    code = (
        'const alg = { name: "RSA-PSS", saltLength: 32 };\n'
        "crypto.subtle.sign(alg, k, d);\n"
        "function f() {\n"
        '  const b = { name: "RSA-PSS" };\n'
        "  crypto.subtle.sign(b, k, d);\n"
        "  b.saltLength = 64;\n"
        "}\n"
        "function g() {\n"
        '  const c = { name: "RSA-PSS" };\n'
        "  Object.assign(c, x);\n"
        "  crypto.subtle.sign(c, k, d);\n"
        '  const u = ["sign"];\n'
        '  u.push("verify");\n'
        "  crypto.subtle.sign(u, k, d);\n"
        "}\n"
    )
    assert arguments(tmp_path, code, "SubtleCrypto.sign") == [
        (ObjectValue((("name", Literal("RSA-PSS")), ("saltLength", Literal(32)))),),
        (),
        (),
        (),
    ]


def test_array_with_spread_keeps_known_items(tmp_path: Path) -> None:
    code = 'crypto.subtle.digest(["HS256", ...more, x, "RS256"], d);\n'
    assert arguments(tmp_path, code, "SubtleCrypto.digest") == [
        (ArrayValue((Literal("HS256"), None, None, Literal("RS256"))),)
    ]


def test_large_literals_are_not_captured(tmp_path: Path) -> None:
    properties = ", ".join(f"p{i}: {i}" for i in range(MAX_PROPERTIES + 1))
    items = ", ".join(str(i) for i in range(MAX_ITEMS + 1))
    code = (
        f"crypto.subtle.digest({{ {properties} }}, d);\n"
        f"crypto.subtle.digest([{items}], d);\n"
    )
    assert arguments(tmp_path, code, "SubtleCrypto.digest") == [(), ()]


def test_object_values_round_trip_the_cache(tmp_path: Path) -> None:
    code = IMPORT + (
        'crypto.subtle.generateKey({ name: "HMAC", hash: { name: "SHA-1" } }, '
        'true, ["sign"]);\n'
    )
    result = scan_js(tmp_path, code)
    source = SourceFile(tmp_path / "a.ts", LocalOrigin())
    with Cache(tmp_path / "cache.db") as cache:
        cache.put(source, "key", result)
    with Cache(tmp_path / "cache.db") as cache:
        assert cache.get(source, "key") == result.sites
