"""Building Swift catalogs from symbol graphs (cut-down hand-written graphs)."""

import io
import json
from pathlib import Path
from typing import Any

from cryptogrep.build import build_catalog
from cryptogrep.languages import load_plugin
from cryptogrep.languages.swift import Plugin

CK = "s:9CryptoKit"


def frag(kind: str, spelling: str, precise: str | None = None) -> dict[str, str]:
    found = {"kind": kind, "spelling": spelling}
    if precise is not None:
        found["preciseIdentifier"] = precise
    return found


def text(spelling: str) -> dict[str, str]:
    return frag("text", spelling)


def ref(spelling: str, precise: str | None = None) -> dict[str, str]:
    return frag("typeIdentifier", spelling, precise)


def param(name: str, *type_fragments: dict[str, str]) -> dict[str, Any]:
    return {
        "name": name,
        "declarationFragments": [frag("identifier", name), text(": "), *type_fragments],
    }


def symbol(
    kind: str,
    path: list[str],
    precise: str,
    declaration: list[dict[str, str]] | None = None,
    parameters: list[dict[str, Any]] | None = None,
    returns: list[dict[str, str]] | None = None,
    availability: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    found: dict[str, Any] = {
        "kind": {"identifier": kind, "displayName": kind},
        "identifier": {"precise": precise, "interfaceLanguage": "swift"},
        "pathComponents": path,
        "names": {"title": path[-1]},
        "declarationFragments": declaration or [],
        "accessLevel": "public",
    }
    if parameters is not None or returns is not None:
        found["functionSignature"] = {
            "parameters": parameters or [],
            "returns": returns or [],
        }
    if availability is not None:
        found["availability"] = availability
    return found


def graph(
    module: str,
    symbols: list[dict[str, Any]],
    relationships: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "metadata": {"formatVersion": {"major": 0, "minor": 6, "patch": 0}},
        "module": {"name": module, "platform": {"operatingSystem": {"name": "ios"}}},
        "symbols": symbols,
        "relationships": relationships or [],
    }


SHA256 = f"{CK}6SHA256V"
DIGEST = f"{CK}12SHA256DigestV"
HASH_FUNCTION = f"{CK}12HashFunctionP"
KEY = f"{CK}12SymmetricKeyV"
KEY_SIZE = f"{CK}16SymmetricKeySizeV"
AES = f"{CK}3AESO"
GCM = f"{CK}3AESO3GCMO"
BOX = f"{CK}3AESO3GCMO9SealedBoxV"
NONCE = f"{CK}3AESO3GCMO5NonceV"

CRYPTOKIT = graph(
    "CryptoKit",
    [
        symbol("swift.struct", ["SHA256"], SHA256),
        symbol("swift.struct", ["SHA256Digest"], DIGEST),
        symbol("swift.protocol", ["HashFunction"], HASH_FUNCTION),
        symbol(
            "swift.typealias",
            ["SHA256", "Digest"],
            f"{CK}6SHA256V6Digesta",
            [text("typealias Digest = "), ref("SHA256Digest", DIGEST)],
        ),
        symbol(
            "swift.type.method",
            ["SHA256", "hash(data:)"],
            f"{CK}12HashFunctionPAAE4hash::SYNTHESIZED::{SHA256}",
            parameters=[param("data", ref("D"))],
            returns=[
                ref("Self"),
                text("."),
                ref("Digest", f"{CK}12HashFunctionP6DigestQa"),
            ],
        ),
        symbol(
            "swift.method",
            ["SHA256Digest", "map(_:)"],
            f"s:SlsE3mapyqd__qd__7ElementQzKXEKlF::SYNTHESIZED::{DIGEST}",
            parameters=[param("transform", ref("T"))],
            returns=[text("["), ref("T"), text("]")],
        ),
        symbol(
            "swift.method",
            ["SHA256", "finalize()"],
            f"{SHA256}8finalizeAA12SHA256DigestVyF",
            parameters=[],
            returns=[
                ref("SHA256", SHA256),
                text("."),
                ref("Digest", f"{SHA256}6Digesta"),
            ],
        ),
        symbol(
            "swift.func.op", ["SHA256Digest", "==(_:_:)"], f"{DIGEST}2eeoiySbAC_ACtFZ"
        ),
        symbol("swift.struct", ["SymmetricKey"], KEY),
        symbol("swift.struct", ["SymmetricKeySize"], KEY_SIZE),
        symbol(
            "swift.type.property",
            ["SymmetricKeySize", "bits256"],
            f"{KEY_SIZE}7bits256ACvpZ",
            [
                text("static var bits256: "),
                ref("SymmetricKeySize", KEY_SIZE),
                text(" { get }"),
            ],
        ),
        symbol(
            "swift.property",
            ["SymmetricKey", "bitCount"],
            f"{KEY}8bitCountSivp",
            [text("var bitCount: "), ref("Int", "s:Si"), text(" { get }")],
        ),
        symbol(
            "swift.init",
            ["SymmetricKey", "init(size:)"],
            f"{KEY}4sizeAcA0cD4SizeV_tcfc",
            parameters=[param("size", ref("SymmetricKeySize", KEY_SIZE))],
        ),
        symbol(
            "swift.init",
            ["SymmetricKey", "init(data:)"],
            f"{KEY}4dataACx_tc",
            parameters=[param("data", ref("D"))],
        ),
        symbol("swift.enum", ["AES"], AES),
        symbol("swift.enum", ["AES", "GCM"], GCM),
        symbol("swift.struct", ["AES", "GCM", "SealedBox"], BOX),
        symbol("swift.struct", ["AES", "GCM", "Nonce"], NONCE),
        symbol(
            "swift.property",
            ["AES", "GCM", "SealedBox", "combined"],
            f"{BOX}8combined10Foundation4DataVSgvp",
            [
                text("var combined: "),
                ref("Data", "s:10Foundation4DataV"),
                text("? { get }"),
            ],
        ),
        symbol(
            "swift.type.method",
            ["AES", "GCM", "seal(_:using:nonce:)"],
            f"{GCM}4seal_5using5nonce",
            parameters=[
                param("message", ref("Plaintext")),
                param("using", ref("SymmetricKey", KEY)),
                param(
                    "nonce",
                    ref("AES", AES),
                    text("."),
                    ref("GCM", GCM),
                    text("."),
                    ref("Nonce", NONCE),
                    text("?"),
                ),
            ],
            returns=[
                ref("AES", AES),
                text("."),
                ref("GCM", GCM),
                text("."),
                ref("SealedBox", BOX),
            ],
        ),
        symbol(
            "swift.type.method",
            ["AES", "GCM", "open(_:using:)"],
            f"{GCM}4open_5using",
            parameters=[param("sealedBox", ref("SealedBox", BOX))],
            returns=[ref("Data", "s:10Foundation4DataV")],
            availability=[{"domain": "iOS", "deprecated": {"major": 20, "minor": 0}}],
        ),
        symbol(
            "swift.type.method",
            ["AES", "GCM", "legacy()"],
            f"{GCM}6legacy",
            parameters=[],
            returns=[],
            availability=[{"domain": "*", "isUnconditionallyUnavailable": True}],
        ),
        symbol(
            "swift.method",
            ["SymmetricKey", "make()"],
            f"{KEY}4make",
            parameters=[],
            returns=[
                frag("keyword", "some"),
                text(" "),
                ref("HashFunction", HASH_FUNCTION),
            ],
        ),
        symbol(
            "swift.method",
            ["SymmetricKey", "pair()"],
            f"{KEY}4pair",
            parameters=[],
            returns=[
                text("("),
                ref("SymmetricKey", KEY),
                text(", "),
                ref("SymmetricKey", KEY),
                text(")"),
            ],
        ),
        symbol(
            "swift.method",
            ["SymmetricKey", "copy()"],
            f"{KEY}4copy",
            parameters=[],
            returns=[ref("Self")],
        ),
        symbol(
            "swift.method",
            ["SymmetricKey", "maybe()"],
            f"{KEY}5maybe",
            parameters=[],
            returns=[ref("SymmetricKey", KEY), text("?")],
        ),
    ],
    [
        {"kind": "conformsTo", "source": SHA256, "target": HASH_FUNCTION},
        {
            "kind": "conformsTo",
            "source": SHA256,
            "target": "s:SQ",
            "targetFallback": "Swift.Equatable",
        },
    ],
)


def build(
    tmp_path: Path, *graphs: tuple[str, dict[str, Any]], fields: list[str] | None = None
) -> dict[str, Any]:
    for name, data in graphs:
        (tmp_path / name).write_text(json.dumps(data))
    result = build_catalog(
        load_plugin("swift"), tmp_path, "lib", "1", fields=fields or []
    )
    assert result.unreadable == []
    return json.loads(result.catalog)["modules"]


def cryptokit(tmp_path: Path, fields: list[str] | None = None) -> dict[str, Any]:
    return build(tmp_path, ("CryptoKit.symbols.json", CRYPTOKIT), fields=fields)[
        "CryptoKit"
    ]


def test_library_types_matches_graph_suffix_exactly(tmp_path: Path) -> None:
    valid = graph("CryptoKit", [symbol("swift.struct", ["SHA256"], SHA256)])
    extra = graph("Extra", [symbol("swift.struct", ["AES"], AES)])
    (tmp_path / "valid.symbols.json").write_text(json.dumps(valid))
    (tmp_path / "extra.symbols.JSON").write_text(json.dumps(extra))
    types, _ = Plugin().library_types(tmp_path)
    assert set(types) == {SHA256}


def test_names_and_kinds(tmp_path: Path) -> None:
    module = cryptokit(tmp_path, fields=["CryptoKit.*"])
    assert set(module["symbols"]) == {
        "SHA256",
        "SHA256Digest",
        "HashFunction",
        "SHA256.Digest",
        "SHA256.hash",
        "SHA256.finalize",
        "SymmetricKey",
        "SymmetricKeySize",
        "SymmetricKeySize.bits256",
        "SymmetricKey.bitCount",
        "AES",
        "AES.GCM",
        "AES.GCM.SealedBox",
        "AES.GCM.Nonce",
        "AES.GCM.SealedBox.combined",
        "AES.GCM.seal",
        "AES.GCM.open",
        "SymmetricKey.make",
        "SymmetricKey.pair",
        "SymmetricKey.copy",
        "SymmetricKey.maybe",
    }
    assert module["parameters"]["AES.GCM.seal"] == ["_", "using", "nonce"]
    assert module["fields"]["SymmetricKeySize.bits256"] == {
        "module": "CryptoKit",
        "name": "SymmetricKeySize",
    }


def test_properties_are_fields(tmp_path: Path) -> None:
    module = cryptokit(tmp_path)
    assert "SymmetricKey.bitCount" not in module["symbols"]
    assert "AES.GCM.SealedBox.combined" not in module["symbols"]
    assert "SymmetricKeySize.bits256" in module["symbols"]


def test_inits_give_type_parameters(tmp_path: Path) -> None:
    module = cryptokit(tmp_path)
    # `init(size:)` and `init(data:)`: each label has its own position.
    assert module["parameters"]["SymmetricKey"] == ["data", "size"]
    assert module["parameter_types"]["SymmetricKey"] == {
        "2": {"module": "CryptoKit", "name": "SymmetricKeySize"}
    }
    assert "SymmetricKey.init" not in module["symbols"]


def test_results(tmp_path: Path) -> None:
    returns = cryptokit(tmp_path)["returns"]
    sealed = {"module": "CryptoKit", "name": "AES.GCM.SealedBox"}
    key = {"module": "CryptoKit", "name": "SymmetricKey"}
    digest = {"module": "CryptoKit", "name": "SHA256Digest"}
    assert returns["AES.GCM.seal"] == [sealed]
    assert returns["SHA256.hash"] == [digest]
    assert returns["SHA256.finalize"] == [digest]
    assert returns["SymmetricKey.copy"] == [key]
    assert returns["SymmetricKey.maybe"] == [key]
    assert returns["SymmetricKey.make"] == [
        {"module": "CryptoKit", "name": "HashFunction"}
    ]
    assert "SymmetricKey.pair" not in returns
    assert "AES.GCM.open" not in returns


def test_parameter_types(tmp_path: Path) -> None:
    types = cryptokit(tmp_path)["parameter_types"]
    assert types["AES.GCM.seal"] == {
        "2": {"module": "CryptoKit", "name": "SymmetricKey"},
        "3": {"module": "CryptoKit", "name": "AES.GCM.Nonce"},
    }


def test_bases_from_relationships(tmp_path: Path) -> None:
    types = cryptokit(tmp_path)["types"]
    assert types["SHA256"] == [{"module": "CryptoKit", "name": "HashFunction"}]
    assert types["SHA256.Digest"] == [{"module": "CryptoKit", "name": "SHA256Digest"}]


def test_synthesized_members(tmp_path: Path) -> None:
    symbols = cryptokit(tmp_path)["symbols"]
    assert "SHA256.hash" in symbols
    assert "SHA256Digest.map" not in symbols


def test_unavailable_left_out_and_deprecated_kept(tmp_path: Path) -> None:
    symbols = cryptokit(tmp_path)["symbols"]
    assert "AES.GCM.legacy" not in symbols
    assert "AES.GCM.open" in symbols


SEC_KEY = "c:@T@SecKeyRef"
SEC_ALGORITHM = "c:@T@SecKeyAlgorithm"

SECURITY = graph(
    "Security",
    [
        symbol("swift.class", ["SecKey"], SEC_KEY),
        symbol("swift.struct", ["SecKeyAlgorithm"], SEC_ALGORITHM),
        symbol(
            "swift.type.property",
            ["SecKeyAlgorithm", "rsaSignatureRaw"],
            "c:@kSecKeyAlgorithmRSASignatureRaw",
            [
                text("static let rsaSignatureRaw: "),
                ref("SecKeyAlgorithm", SEC_ALGORITHM),
            ],
        ),
        symbol(
            "swift.func",
            ["SecKeyCreateSignature(_:_:_:_:)"],
            "c:@F@SecKeyCreateSignature",
            parameters=[
                param("key", ref("SecKey", SEC_KEY)),
                param("algorithm", ref("SecKeyAlgorithm", SEC_ALGORITHM)),
                param("dataToSign", ref("CFData", "c:@T@CFDataRef")),
                param("error", ref("UnsafeMutablePointer", "s:Sp")),
            ],
            returns=[ref("CFData", "c:@T@CFDataRef"), text("?")],
        ),
        symbol(
            "swift.func",
            ["SecKeyCreateRandomKey(_:_:)"],
            "c:@F@SecKeyCreateRandomKey",
            parameters=[
                param("parameters", ref("CFDictionary", "c:@T@CFDictionaryRef"))
            ],
            returns=[ref("SecKey", SEC_KEY), text("?")],
        ),
        symbol(
            "swift.var",
            ["kSecAttrKeyType"],
            "c:@kSecAttrKeyType",
            [text("let kSecAttrKeyType: "), ref("CFString", "c:@T@CFStringRef")],
        ),
        symbol(
            "swift.typealias",
            ["CCAlgorithm"],
            "c:@T@CCAlgorithm",
            [text("typealias CCAlgorithm = "), ref("UInt32", "s:s6UInt32V")],
        ),
        symbol(
            "swift.method",
            ["SecPadding", "contains(_:)"],
            "s:s10SetAlgebraPsE8containsySb7ElementQzF::SYNTHESIZED::c:@E@SecPadding",
            parameters=[param("member", ref("SecPadding", "c:@E@SecPadding"))],
            returns=[ref("Bool", "s:Sb")],
        ),
        symbol("swift.struct", ["SecPadding"], "c:@E@SecPadding"),
        symbol(
            "swift.type.property",
            ["SecPadding", "PKCS1"],
            "c:@E@SecPadding@kSecPaddingPKCS1",
            [
                text("static var PKCS1: "),
                ref("SecPadding", "c:@E@SecPadding"),
                text(" { get }"),
            ],
        ),
        symbol(
            "swift.enum.case",
            ["SecTrustResultType", "proceed"],
            "c:@E@SecTrustResultType@kSecTrustResultProceed",
            [text("case proceed")],
        ),
        symbol("swift.enum", ["SecTrustResultType"], "c:@E@SecTrustResultType"),
    ],
)


def test_c_declarations(tmp_path: Path) -> None:
    module = build(tmp_path, ("Security.symbols.json", SECURITY))["Security"]
    assert set(module["symbols"]) == {
        "SecKey",
        "SecKeyAlgorithm",
        "SecKeyAlgorithm.rsaSignatureRaw",
        "SecKeyCreateSignature",
        "SecKeyCreateRandomKey",
        "kSecAttrKeyType",
        "SecPadding",
        "SecPadding.PKCS1",
        "SecTrustResultType",
        "SecTrustResultType.proceed",
    }
    assert module["parameters"]["SecKeyCreateSignature"] == ["_", "_", "_", "_"]
    assert module["parameter_types"]["SecKeyCreateSignature"] == {
        "1": {"module": "Security", "name": "SecKey"},
        "2": {"module": "Security", "name": "SecKeyAlgorithm"},
    }
    assert module["returns"]["SecKeyCreateRandomKey"] == [
        {"module": "Security", "name": "SecKey"}
    ]
    assert module["fields"]["SecTrustResultType.proceed"] == {
        "module": "Security",
        "name": "SecTrustResultType",
    }
    assert module["fields"]["SecKeyAlgorithm.rsaSignatureRaw"] == {
        "module": "Security",
        "name": "SecKeyAlgorithm",
    }


EXTRAS = graph(
    "CryptoExtras",
    [
        symbol("swift.struct", ["AES", "_CBC"], f"{AES}12CryptoExtrasE4_CBCO"),
        symbol(
            "swift.type.method",
            ["AES", "_CBC", "encrypt(_:using:iv:)"],
            f"{AES}12CryptoExtrasE4_CBCO7encrypt",
            parameters=[
                param("plaintext", ref("Plaintext")),
                param("using", ref("SymmetricKey", KEY)),
                param(
                    "iv",
                    ref("AES", AES),
                    text("."),
                    ref("_CBC", f"{AES}12CryptoExtrasE4_CBCO"),
                    text("."),
                    ref("IV"),
                ),
            ],
            returns=[ref("Data", "s:10Foundation4DataV")],
        ),
        symbol(
            "swift.method",
            ["SymmetricKey", "wrapped()"],
            f"{KEY}12CryptoExtrasE7wrapped",
            parameters=[],
            returns=[ref("SymmetricKey", KEY)],
        ),
    ],
)


def test_extension_of_other_module(tmp_path: Path) -> None:
    modules = build(tmp_path, ("CryptoExtras@CryptoKit.symbols.json", EXTRAS))
    module = modules["CryptoExtras"]
    assert set(module["symbols"]) == {
        "AES._CBC",
        "AES._CBC.encrypt",
        "SymmetricKey.wrapped",
    }
    assert module["types"] == {"AES._CBC": []}
    assert module["returns"]["SymmetricKey.wrapped"] == [
        {"module": "CryptoKit", "name": "SymmetricKey"}
    ]


def test_not_a_symbol_graph(tmp_path: Path, log_sink: io.StringIO) -> None:
    bad = tmp_path / "Bad.symbols.json"
    bad.write_text('{"something": "else"}')
    broken = tmp_path / "Broken.symbols.json"
    broken.write_text("{")
    (tmp_path / "CryptoKit.symbols.json").write_text(json.dumps(CRYPTOKIT))
    result = build_catalog(load_plugin("swift"), tmp_path, "lib", "1")
    assert sorted(result.unreadable) == [bad, broken]
    assert f"cannot read '{bad}'\n" in log_sink.getvalue()
    assert list(json.loads(result.catalog)["modules"]) == ["CryptoKit"]


def test_overloads_that_return_nothing_do_not_hide_results(tmp_path: Path) -> None:
    box = f"{CK}10ChaChaPolyO9SealedBoxV"
    data = graph(
        "CryptoKit",
        [
            symbol("swift.enum", ["ChaChaPoly"], f"{CK}10ChaChaPolyO"),
            symbol("swift.struct", ["ChaChaPoly", "SealedBox"], box),
            symbol(
                "swift.type.method",
                ["ChaChaPoly", "seal(_:using:)"],
                f"{CK}10ChaChaPolyO4seal",
                parameters=[param("message", ref("M")), param("using", ref("K"))],
                returns=[
                    ref("ChaChaPoly", f"{CK}10ChaChaPolyO"),
                    text("."),
                    ref("SealedBox", box),
                ],
            ),
            symbol(
                "swift.type.method",
                ["ChaChaPoly", "seal(inPlace:using:)"],
                f"{CK}10ChaChaPolyO4seal7inPlace",
                parameters=[param("inPlace", ref("M")), param("using", ref("K"))],
                returns=[],
            ),
            symbol(
                "swift.type.method",
                ["ChaChaPoly", "open(_:)"],
                f"{CK}10ChaChaPolyO4open",
                parameters=[param("box", ref("SealedBox", box))],
                returns=[ref("Data", "s:10Foundation4DataV")],
            ),
        ],
    )
    module = build(tmp_path, ("CryptoKit.symbols.json", data))["CryptoKit"]
    assert module["returns"]["ChaChaPoly.seal"] == [
        {"module": "CryptoKit", "name": "ChaChaPoly.SealedBox"}
    ]
    assert "ChaChaPoly.open" in module["symbols"]


def test_alias_of_a_nested_type(tmp_path: Path) -> None:
    insecure = f"{CK}8InsecureO"
    md5 = f"{CK}8InsecureO3MD5V"
    digest = f"{CK}8InsecureO9MD5DigestV"
    data = graph(
        "CryptoKit",
        [
            symbol("swift.enum", ["Insecure"], insecure),
            symbol("swift.struct", ["Insecure", "MD5"], md5),
            symbol("swift.struct", ["Insecure", "MD5Digest"], digest),
            symbol(
                "swift.typealias",
                ["Insecure", "MD5", "Digest"],
                f"{md5}6Digesta",
                [
                    text("typealias Digest = "),
                    ref("Insecure", insecure),
                    text("."),
                    ref("MD5Digest", digest),
                ],
            ),
            symbol(
                "swift.type.method",
                ["Insecure", "MD5", "hash(data:)"],
                f"{CK}12HashFunctionPAAE4hash::SYNTHESIZED::{md5}",
                parameters=[param("data", ref("D"))],
                returns=[
                    ref("Self"),
                    text("."),
                    ref("Digest", f"{CK}12HashFunctionP6DigestQa"),
                ],
            ),
        ],
    )
    module = build(tmp_path, ("CryptoKit.symbols.json", data))["CryptoKit"]
    digest_ref = {"module": "CryptoKit", "name": "Insecure.MD5Digest"}
    assert module["returns"]["Insecure.MD5.hash"] == [digest_ref]
    assert module["types"]["Insecure.MD5.Digest"] == [digest_ref]


def test_only_public_symbols(tmp_path: Path) -> None:
    hidden = symbol("swift.struct", ["AES", "Helper"], f"{AES}6HelperV")
    hidden["accessLevel"] = "internal"
    opened = symbol("swift.class", ["AES", "Box"], f"{AES}3BoxC")
    opened["accessLevel"] = "open"
    data = graph("CryptoKit", [symbol("swift.enum", ["AES"], AES), hidden, opened])
    symbols = build(tmp_path, ("CryptoKit.symbols.json", data))["CryptoKit"]["symbols"]
    assert symbols == ["AES", "AES.Box"]


def test_references_to_an_extended_module_from_any_graph(tmp_path: Path) -> None:
    own = graph(
        "CryptoExtras",
        [
            symbol("swift.enum", ["KDF"], "s:12CryptoExtras3KDFO"),
            symbol(
                "swift.type.method",
                ["KDF", "deriveKey()"],
                "s:12CryptoExtras3KDFO9deriveKey",
                parameters=[],
                returns=[ref("SymmetricKey", KEY)],
            ),
        ],
    )
    modules = build(
        tmp_path,
        ("CryptoExtras.symbols.json", own),
        ("CryptoExtras@CryptoKit.symbols.json", EXTRAS),
    )
    assert modules["CryptoExtras"]["returns"]["KDF.deriveKey"] == [
        {"module": "CryptoKit", "name": "SymmetricKey"}
    ]


def test_modules_extended_only_by_hidden_members_do_not_count(tmp_path: Path) -> None:
    rsa = "s:12CryptoExtras4_RSAO7SigningO10PrivateKeyV"
    key_size = "s:12CryptoExtras4_RSAO7SigningO7KeySizeV"
    own = graph(
        "CryptoExtras",
        [
            symbol("swift.struct", ["_RSA", "Signing", "PrivateKey"], rsa),
            symbol("swift.struct", ["_RSA", "Signing", "KeySize"], key_size),
            symbol(
                "swift.init",
                ["_RSA", "Signing", "PrivateKey", "init(keySize:)"],
                f"{rsa}7keySize",
                parameters=[param("keySize", ref("KeySize", key_size))],
            ),
            symbol(
                "swift.init",
                ["_RSA", "Signing", "PrivateKey", "init(n:)"],
                f"{rsa}1n",
                parameters=[
                    param(
                        "n",
                        frag("keyword", "some"),
                        text(" "),
                        ref("ContiguousBytes", "s:10Foundation15ContiguousBytesP"),
                    )
                ],
            ),
        ],
    )
    # Foundation's graph holds only members of the standard library.
    foundation = graph(
        "CryptoExtras",
        [
            symbol(
                "swift.method",
                ["Data", "popLast()"],
                "s:SKs11SubSequenceQzRszrlE7popLast::SYNTHESIZED::s:10Foundation4DataV",
            )
        ],
    )
    modules = build(
        tmp_path,
        ("CryptoExtras.symbols.json", own),
        ("CryptoExtras@Foundation.symbols.json", foundation),
    )
    assert modules["CryptoExtras"]["parameter_types"]["_RSA.Signing.PrivateKey"] == {
        "1": {"module": "CryptoExtras", "name": "_RSA.Signing.KeySize"}
    }


def test_members_from_protocols_of_an_extended_module(tmp_path: Path) -> None:
    sha = "s:12CryptoExtras9SHA512256V"
    own = graph(
        "CryptoExtras",
        [
            symbol("swift.struct", ["SHA512256"], sha),
            symbol(
                "swift.type.method",
                ["SHA512256", "hash(data:)"],
                f"{CK}12HashFunctionPAAE4hash::SYNTHESIZED::{sha}",
                parameters=[param("data", ref("D"))],
                returns=[],
            ),
        ],
    )
    modules = build(
        tmp_path,
        ("CryptoExtras.symbols.json", own),
        ("CryptoExtras@CryptoKit.symbols.json", EXTRAS),
    )
    assert "SHA512256.hash" in modules["CryptoExtras"]["symbols"]


def test_generic_result_types(tmp_path: Path) -> None:
    key = "s:12CryptoExtras4_RSAO13BlindSigningO9PublicKeyV"
    private = "s:12CryptoExtras4_RSAO13BlindSigningO10PrivateKeyV"
    own = graph(
        "CryptoExtras",
        [
            symbol("swift.struct", ["_RSA", "BlindSigning", "PublicKey"], key),
            symbol("swift.struct", ["_RSA", "BlindSigning", "PrivateKey"], private),
            symbol(
                "swift.property",
                ["_RSA", "BlindSigning", "PrivateKey", "publicKey"],
                f"{private}9publicKey",
                [
                    text("var publicKey: "),
                    ref("_RSA", "s:12CryptoExtras4_RSAO"),
                    text("."),
                    ref("BlindSigning", "s:12CryptoExtras4_RSAO13BlindSigningO"),
                    text("."),
                    ref("PublicKey", key),
                    text("<"),
                    ref("H"),
                    text("> { get }"),
                ],
            ),
        ],
    )
    modules = build(tmp_path, ("CryptoExtras.symbols.json", own), fields=["*"])
    assert modules["CryptoExtras"]["fields"][
        "_RSA.BlindSigning.PrivateKey.publicKey"
    ] == {
        "module": "CryptoExtras",
        "name": "_RSA.BlindSigning.PublicKey",
    }


def test_overloads_share_the_labels_of_the_longest(tmp_path: Path) -> None:
    hkdf = f"{CK}4HKDFV"
    key = ref("SymmetricKey", KEY)

    def derive(labels: list[str], suffix: str) -> dict[str, Any]:
        types = {"inputKeyMaterial": key, "output": ref("Output")}
        return symbol(
            "swift.type.method",
            ["HKDF", f"deriveKey({''.join(label + ':' for label in labels)})"],
            f"{hkdf}9deriveKey{suffix}",
            parameters=[
                param(label, types.get(label, ref("Int", "s:Si"))) for label in labels
            ],
            returns=[key],
        )

    data = graph(
        "CryptoKit",
        [
            symbol("swift.struct", ["HKDF"], hkdf),
            symbol("swift.struct", ["SymmetricKey"], KEY),
            derive(["inputKeyMaterial", "salt", "info", "output"], "a"),
            derive(["inputKeyMaterial", "salt", "info", "outputByteCount"], "b"),
            derive(["inputKeyMaterial", "info", "outputByteCount"], "c"),
            derive(["inputKeyMaterial", "outputByteCount"], "d"),
        ],
    )
    module = build(tmp_path, ("CryptoKit.symbols.json", data))["CryptoKit"]
    # Swift passes these arguments by label, so every overload numbers them
    # as the longest overload that the others agree with most does, and
    # labels it lacks come after its own.
    assert module["parameters"]["HKDF.deriveKey"] == [
        "inputKeyMaterial",
        "salt",
        "info",
        "outputByteCount",
        "output",
    ]
    assert module["parameter_types"]["HKDF.deriveKey"] == {
        "1": {"module": "CryptoKit", "name": "SymmetricKey"}
    }
