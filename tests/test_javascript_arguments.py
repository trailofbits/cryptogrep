import json
from pathlib import Path

from javascript_catalog import NODE, scan_js, scanned_sites

from cryptogrep.cache import Cache
from cryptogrep.catalog import Catalog
from cryptogrep.languages import load_plugin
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
from cryptogrep.scanner import Scanner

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
        (Literal("3a"),),
        (),
        (Literal("sha256"),),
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
        (ObjectValue((("name", Literal("RSA-PSS")),)),),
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


TLS_IMPORT = 'import * as tls from "node:tls";\n'


def field_sites(
    tmp_path: Path, code: str, file: str = "a.ts"
) -> list[tuple[str, str, tuple[Argument | None, ...]]]:
    return [
        (s.text, s.target.name, s.arguments)
        for s in scanned_sites(tmp_path, TLS_IMPORT + code, name=file)
    ]


def test_typed_object_literal_keys_are_field_sites(tmp_path: Path) -> None:
    code = 'tls.connect({ host, minVersion: "TLSv1", ciphers: c, port: 443 });\n'
    options = ObjectValue(
        (
            ("host", None),
            ("minVersion", Literal("TLSv1")),
            ("ciphers", None),
            ("port", Literal(443)),
        )
    )
    assert field_sites(tmp_path, code) == [
        ("tls.connect", "connect", (options,)),
        ("minVersion", "ConnectionOptions.minVersion", (Literal("TLSv1"),)),
        ("ciphers", "ConnectionOptions.ciphers", ()),
    ]


def test_shorthand_typed_key(tmp_path: Path) -> None:
    code = 'const minVersion = "TLSv1.2";\ntls.connect({ minVersion });\n'
    assert field_sites(tmp_path, code)[1:] == [
        ("minVersion", "ConnectionOptions.minVersion", (Literal("TLSv1.2"),))
    ]


def test_annotated_literal(tmp_path: Path) -> None:
    code = (
        'const o: tls.ConnectionOptions = { minVersion: "TLSv1.2" };\n'
        'const p = { minVersion: "TLSv1.3" } satisfies tls.ConnectionOptions;\n'
        'const q = { minVersion: "TLSv1" } as tls.ConnectionOptions;\n'
    )
    assert [(t, n, a) for t, n, a in field_sites(tmp_path, code) if "." in n] == [
        ("minVersion", "ConnectionOptions.minVersion", (Literal("TLSv1.2"),)),
        ("minVersion", "ConnectionOptions.minVersion", (Literal("TLSv1.3"),)),
        ("minVersion", "ConnectionOptions.minVersion", (Literal("TLSv1"),)),
    ]


def test_nested_typed_literal(tmp_path: Path) -> None:
    code = 'tls.connect({ secureContext: { minVersion: "TLSv1.1" } });\n'
    assert [(t, n, a) for t, n, a in field_sites(tmp_path, code)][1:] == [
        (
            "secureContext",
            "ConnectionOptions.secureContext",
            (ObjectValue((("minVersion", Literal("TLSv1.1")),)),),
        ),
        ("minVersion", "SecureContextOptions.minVersion", (Literal("TLSv1.1"),)),
    ]


def test_typed_literal_of_a_method_parameter(tmp_path: Path) -> None:
    code = (
        'import { SignJWT } from "jose";\n'
        'new SignJWT(c).setProtectedHeader({ alg: "ES256", typ: "JWT" });\n'
    )
    names = [n for _, n, _ in field_sites(tmp_path, code)]
    assert names == ["SignJWT", "SignJWT.setProtectedHeader", "JWTHeaderParameters.alg"]


def test_typed_keys_replaced_later_carry_no_value(tmp_path: Path) -> None:
    code = (
        "tls.connect({\n"
        '  minVersion: "TLSv1.2", ...extra, ciphers: "a",\n'
        '  secureContext: c, secureContext: { minVersion: "TLSv1.3" },\n'
        "});\n"
    )
    assert field_sites(tmp_path, code)[1:] == [
        ("minVersion", "ConnectionOptions.minVersion", ()),
        ("ciphers", "ConnectionOptions.ciphers", (Literal("a"),)),
        ("secureContext", "ConnectionOptions.secureContext", ()),
        (
            "secureContext",
            "ConnectionOptions.secureContext",
            (ObjectValue((("minVersion", Literal("TLSv1.3")),)),),
        ),
        ("minVersion", "SecureContextOptions.minVersion", (Literal("TLSv1.3"),)),
    ]


def test_literal_held_in_a_variable_gives_field_sites(tmp_path: Path) -> None:
    code = (
        'const o = { host, minVersion: "TLSv1" };\n'
        "tls.connect(o);\n"
        "tls.connect(o);\n"
        'const s = { ...x, minVersion: "TLSv1.1", ciphers: "a", ...y };\n'
        "tls.connect(s);\n"
    )
    options = ObjectValue((("host", None), ("minVersion", Literal("TLSv1"))))
    sites = scanned_sites(tmp_path, TLS_IMPORT + code)
    assert [(s.location.start_line, s.target.name, s.arguments) for s in sites] == [
        (3, "connect", (options,)),
        (2, "ConnectionOptions.minVersion", (Literal("TLSv1"),)),
        (4, "connect", (options,)),
        (6, "connect", (ObjectValue(()),)),
        (5, "ConnectionOptions.minVersion", ()),
        (5, "ConnectionOptions.ciphers", ()),
    ]


def test_nested_literals_held_in_variables(tmp_path: Path) -> None:
    code = (
        'const c = { minVersion: "TLSv1.1" };\n'
        "const o = { secureContext: c };\n"
        "tls.connect(o);\n"
    )
    context = ObjectValue((("minVersion", Literal("TLSv1.1")),))
    assert field_sites(tmp_path, code) == [
        ("tls.connect", "connect", (ObjectValue((("secureContext", context),)),)),
        ("secureContext", "ConnectionOptions.secureContext", (context,)),
        ("minVersion", "SecureContextOptions.minVersion", (Literal("TLSv1.1"),)),
    ]


def test_typed_literal_passed_on_is_one_site(tmp_path: Path) -> None:
    code = (
        'const o: tls.ConnectionOptions = { minVersion: "TLSv1.2" };\ntls.connect(o);\n'
    )
    names = [n for _, n, _ in field_sites(tmp_path, code)]
    assert names == ["ConnectionOptions", "ConnectionOptions.minVersion", "connect"]


def test_unrelated_write_preserves_field_sites(tmp_path: Path) -> None:
    code = 'const o = { minVersion: "TLSv1" };\no.x = 1;\ntls.connect(o);\n'
    assert [n for _, n, _ in field_sites(tmp_path, code)] == [
        "connect",
        "ConnectionOptions.minVersion",
    ]


def test_intersection_with_one_catalog_type(tmp_path: Path) -> None:
    code = (
        "interface Extra { proxy: string }\n"
        "const a: tls.ConnectionOptions & net.TcpNetConnectOpts & Extra = "
        '{ host: "x", minVersion: "TLSv1" };\n'
        "a.ciphers = c;\n"
        "const b: tls.ConnectionOptions & tls.SecureContextOptions = "
        '{ minVersion: "TLSv1" };\n'
    )
    assert field_sites(tmp_path, code) == [
        ("tls.ConnectionOptions", "ConnectionOptions", ()),
        ("minVersion", "ConnectionOptions.minVersion", (Literal("TLSv1"),)),
        ("a.ciphers", "ConnectionOptions.ciphers", ()),
        ("tls.ConnectionOptions", "ConnectionOptions", ()),
        ("tls.SecureContextOptions", "SecureContextOptions", ()),
    ]


def test_field_write_carries_value(tmp_path: Path) -> None:
    code = (
        "let o: tls.ConnectionOptions;\n"
        'o.minVersion = "TLSv1";\n'
        'tls.DEFAULT_MIN_VERSION = "TLSv1";\n'
        "const x = o.minVersion;\n"
        'o.minVersion += "x";\n'
        "o.minVersion = other();\n"
    )
    assert field_sites(tmp_path, code)[1:] == [
        ("o.minVersion", "ConnectionOptions.minVersion", (Literal("TLSv1"),)),
        ("tls.DEFAULT_MIN_VERSION", "DEFAULT_MIN_VERSION", (Literal("TLSv1"),)),
        ("o.minVersion", "ConnectionOptions.minVersion", ()),
        ("o.minVersion", "ConnectionOptions.minVersion", ()),
        ("o.minVersion", "ConnectionOptions.minVersion", ()),
    ]


def test_untyped_parameter_gives_no_field_sites(tmp_path: Path) -> None:
    code = 'tls.createSecureContext(x, { minVersion: "TLSv1" });\n'
    assert [n for _, n, _ in field_sites(tmp_path, code)] == ["createSecureContext"]


def test_field_rule_resolves(tmp_path: Path) -> None:
    catalogs = tmp_path / "catalogs" / "javascript"
    catalogs.mkdir(parents=True)
    (catalogs / "node.json").write_text(json.dumps(NODE), encoding="utf-8")
    version = {
        "asset_type": "protocol",
        "protocol": "tls",
        "operation": "configure",
        "version": {"unknown": "selected-by-argument", "argument": 1},
        "arguments": {
            "1": {
                "strings": {
                    "TLSv1": {"version": "1.0"},
                    "TLSv1.2": {"version": "1.2"},
                }
            }
        },
    }
    classification = {
        "library": "Node.js",
        "version": 3,
        "modules": {
            "tls": {
                "symbols": {
                    "ConnectionOptions.minVersion": version,
                    "DEFAULT_MIN_VERSION": version,
                }
            }
        },
    }
    (catalogs / "node.classification.json").write_text(
        json.dumps(classification), encoding="utf-8"
    )
    source = tmp_path / "a.mjs"
    source.write_text(
        'import tls from "node:tls";\n'
        'tls.connect({ minVersion: "TLSv1" });\n'
        'tls.DEFAULT_MIN_VERSION = "TLSv1.2";\n'
        "const v = tls.DEFAULT_MIN_VERSION;\n",
        encoding="utf-8",
    )
    # Only this catalog, without the built-in one of the same library.
    catalog = Catalog()
    catalog.add_dirs([catalogs])
    scanner = Scanner([load_plugin("javascript")], {"javascript": catalog})
    findings = scanner.scan([source]).findings
    assert [
        (f.location.start_line, f.symbol, f.columns.algorithm) for f in findings
    ] == [
        (2, "connect", ""),
        (2, "ConnectionOptions.minVersion", "TLS 1.0"),
        (3, "DEFAULT_MIN_VERSION", "TLS 1.2"),
        (4, "DEFAULT_MIN_VERSION", "TLS"),
    ]
