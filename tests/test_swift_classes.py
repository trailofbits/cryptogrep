from pathlib import Path

from swift_catalog import names_of, scanned_sites

CK = "import CryptoKit\n"


def test_stored_property(tmp_path: Path) -> None:
    code = CK + (
        "class S {\n"
        "  private let key: P256.KeyAgreement.PrivateKey\n"
        "  func f(p: P256.KeyAgreement.PublicKey) throws -> SharedSecret {\n"
        "    return try key.sharedSecretFromKeyAgreement(with: p)\n"
        "  }\n"
        "}\n"
    )
    assert names_of(tmp_path, code) == [
        ("P256.KeyAgreement.PrivateKey", "P256.KeyAgreement.PrivateKey"),
        ("P256.KeyAgreement.PublicKey", "P256.KeyAgreement.PublicKey"),
        ("SharedSecret", "SharedSecret"),
        (
            "key.sharedSecretFromKeyAgreement",
            "P256.KeyAgreement.PrivateKey.sharedSecretFromKeyAgreement",
        ),
    ]


def test_property_from_initialiser(tmp_path: Path) -> None:
    code = CK + (
        "struct S {\n"
        "  func f() { var x = h; x.update(data: d) }\n"
        "  let h = SHA256()\n"
        "}\n"
    )
    assert names_of(tmp_path, code) == [
        ("SHA256", "SHA256"),
        ("x.update", "SHA256.update"),
    ]


def test_self_members(tmp_path: Path) -> None:
    code = CK + (
        "class S {\n"
        "  let k: P256.Signing.PrivateKey\n"
        "  var a: P256.KeyAgreement.PrivateKey\n"
        "  init() {\n    k = .init()\n    self.a = .init()\n  }\n"
        "  func f() { _ = self.k.publicKey; _ = k.publicKey }\n"
        "}\n"
    )
    sites = scanned_sites(tmp_path, code)
    assert [(s.text, s.target.name, s.construction) for s in sites] == [
        ("P256.Signing.PrivateKey", "P256.Signing.PrivateKey", False),
        ("P256.KeyAgreement.PrivateKey", "P256.KeyAgreement.PrivateKey", False),
        (".init", "P256.Signing.PrivateKey", True),
        (".init", "P256.KeyAgreement.PrivateKey", True),
        ("self.k.publicKey", "P256.Signing.PrivateKey.publicKey", False),
        ("k.publicKey", "P256.Signing.PrivateKey.publicKey", False),
    ]


def test_locals_shadow_properties(tmp_path: Path) -> None:
    code = CK + (
        "class S {\n"
        "  let k: P256.Signing.PrivateKey\n"
        "  func f(k: Int) { _ = k.publicKey; _ = self.k.publicKey }\n"
        "}\n"
    )
    assert [text for text, _ in names_of(tmp_path, code)] == [
        "P256.Signing.PrivateKey",
        "self.k.publicKey",
    ]


def test_extension_of_catalog_type(tmp_path: Path) -> None:
    code = CK + (
        "extension SymmetricKey {\n"
        "  var bits: Int { bitCount }\n"
        "  func f() -> Int { self.bitCount }\n"
        "}\n"
        "extension P256: Proto {}\n"
    )
    assert names_of(tmp_path, code) == [
        ("SymmetricKey", "SymmetricKey"),
        ("P256", "P256"),
        ("bitCount", "SymmetricKey.bitCount"),
        ("self.bitCount", "SymmetricKey.bitCount"),
    ]


def test_extension_member_is_local(tmp_path: Path) -> None:
    code = CK + (
        'extension SHA256Digest { func hex() -> String { "" } }\n'
        "func f(d: SHA256Digest) -> String { d.hex() }\n"
    )
    assert names_of(tmp_path, code) == [
        ("SHA256Digest", "SHA256Digest"),
        ("SHA256Digest", "SHA256Digest"),
    ]


def test_extension_shadows_a_catalog_member(tmp_path: Path) -> None:
    code = CK + (
        "extension SymmetricKey { var bitCount: Int { 0 } }\n"
        "func f(k: SymmetricKey) -> Int { k.bitCount }\n"
    )
    assert [name for _, name in names_of(tmp_path, code)] == [
        "SymmetricKey",
        "SymmetricKey",
    ]


def test_conformance_to_catalog_protocol(tmp_path: Path) -> None:
    code = CK + "struct S: HashFunction {}\nlet d = S().hash(data: x)\n"
    assert names_of(tmp_path, code) == [
        ("HashFunction", "HashFunction"),
        ("S().hash", "HashFunction.hash"),
    ]
    code = CK + (
        "struct S: HashFunction { func hash(data: Int) {} }\n"
        "let d = S().hash(data: x)\n"
    )
    assert names_of(tmp_path, code) == [("HashFunction", "HashFunction")]


def test_nested_and_static_members(tmp_path: Path) -> None:
    code = CK + (
        "struct Outer {\n"
        "  struct Inner { let k: SymmetricKey }\n"
        "  static let size = SymmetricKeySize.bits128\n"
        "}\n"
        "func f(i: Outer.Inner) { _ = i.k.bitCount; _ = Outer.size }\n"
    )
    assert names_of(tmp_path, code) == [
        ("SymmetricKey", "SymmetricKey"),
        ("SymmetricKeySize.bits128", "SymmetricKeySize.bits128"),
        ("i.k.bitCount", "SymmetricKey.bitCount"),
    ]


def test_enum_with_associated_values(tmp_path: Path) -> None:
    code = CK + (
        "enum E {\n  case a(SymmetricKey), b\n"
        "  func f() { switch self { case .a(let k): _ = k.bitCount\n"
        "  case .b: break } }\n}\n"
    )
    assert names_of(tmp_path, code) == [("SymmetricKey", "SymmetricKey")]


def test_actor(tmp_path: Path) -> None:
    code = CK + "actor A {\n  let h = SHA256()\n  func f() { h.update(data: d) }\n}\n"
    assert [name for _, name in names_of(tmp_path, code)] == [
        "SHA256",
        "SHA256.update",
    ]


def test_local_protocol_with_catalog_base(tmp_path: Path) -> None:
    code = CK + "protocol P: HashFunction {}\nfunc f(p: P) { p.hash(data: d) }\n"
    assert names_of(tmp_path, code) == [
        ("HashFunction", "HashFunction"),
        ("p.hash", "HashFunction.hash"),
    ]


def test_methods_of_the_file(tmp_path: Path) -> None:
    code = CK + (
        "class S {\n"
        "  func key() -> SymmetricKey { fatalError() }\n"
        "  func f() { _ = key().bitCount; _ = self.key().bitCount }\n"
        "}\n"
        "func g(s: S) { _ = s.key().bitCount }\n"
    )
    assert [text for text, _ in names_of(tmp_path, code)] == [
        "SymmetricKey",
        "key().bitCount",
        "self.key().bitCount",
        "s.key().bitCount",
    ]


def test_typealias(tmp_path: Path) -> None:
    code = CK + "typealias Key = SymmetricKey\nfunc f(k: Key) { _ = k.bitCount }\n"
    assert names_of(tmp_path, code) == [
        ("SymmetricKey", "SymmetricKey"),
        ("Key", "SymmetricKey"),
        ("k.bitCount", "SymmetricKey.bitCount"),
    ]


def test_extension_of_an_unknown_type_is_walked(tmp_path: Path) -> None:
    code = CK + (
        "extension SecIdentity {\n"
        "  func hash(d: Data) -> Data { Data(SHA256.hash(data: d)) }\n"
        "  var key: SymmetricKey { fatalError() }\n"
        "  func f() { _ = key.bitCount }\n"
        "}\n"
    )
    assert names_of(tmp_path, code) == [
        ("SymmetricKey", "SymmetricKey"),
        ("SHA256.hash", "SHA256.hash"),
        ("key.bitCount", "SymmetricKey.bitCount"),
    ]


def test_types_nested_in_extensions_are_walked(tmp_path: Path) -> None:
    code = CK + (
        "extension Other {\n"
        "  enum Inner { static func f() -> Data { Data(SHA256.hash(data: d)) } }\n"
        "}\n"
        "struct Local {}\n"
        "extension Local {\n"
        "  struct N { let k: SymmetricKey; func g() { _ = SHA512.hash(data: d) } }\n"
        "}\n"
        "extension SymmetricKey {\n"
        "  struct M { func h() { _ = SHA256.hash(data: d) } }\n"
        "}\n"
        "func f(n: Local.N) { _ = n.k.bitCount }\n"
    )
    assert names_of(tmp_path, code) == [
        ("SymmetricKey", "SymmetricKey"),
        ("SymmetricKey", "SymmetricKey"),
        ("SHA256.hash", "SHA256.hash"),
        ("SHA512.hash", "HashFunction.hash"),
        ("SHA256.hash", "SHA256.hash"),
        ("n.k.bitCount", "SymmetricKey.bitCount"),
    ]
