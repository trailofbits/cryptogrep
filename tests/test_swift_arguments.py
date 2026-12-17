from pathlib import Path

from swift_catalog import names_of, scanned_sites

from cryptogrep.model import (
    ArrayValue,
    Literal,
    ObjectValue,
    SiteValue,
    UsageSite,
)

CK = "import CryptoKit\n"
CC = "import CommonCrypto\n"
SEC = "import Security\n"


def site(sites: list[UsageSite], name: str) -> UsageSite:
    [found] = [s for s in sites if s.target.name == name]
    return found


def test_literal_arguments(tmp_path: Path) -> None:
    code = CC + 'CCCrypt("x", 256, -1, 0x10, "a\\(b)")\n'
    assert scanned_sites(tmp_path, code)[0].arguments == (
        Literal("x"),
        Literal(256),
        Literal(-1),
        Literal(16),
    )


def test_let_and_unchanged_var(tmp_path: Path) -> None:
    code = CC + (
        "func f() {\n"
        '  let a = "x"\n  var b = 256\n  var c = 1\n  c = 2\n'
        "  var d = 3\n  g(&d)\n  var e = 4\n  e += 1\n"
        "  CCCrypt(a, b, c, d, e)\n"
        "}\n"
    )
    assert scanned_sites(tmp_path, code)[0].arguments == (
        Literal("x"),
        Literal(256),
        Literal(2),
    )


def test_names_assigned_in_closures_are_not_known(tmp_path: Path) -> None:
    code = CC + "func f() {\n  var a = 1\n  g { a = 2 }\n  CCCrypt(a)\n}\n"
    assert scanned_sites(tmp_path, code)[0].arguments == ()


def test_constant_property(tmp_path: Path) -> None:
    code = CC + (
        "struct S {\n  static let size = 32\n  var other = 16\n"
        "  func f() { CCCrypt(S.size, size, other) }\n}\n"
    )
    assert scanned_sites(tmp_path, code)[0].arguments == (Literal(32), Literal(32))


def test_labels_take_parameter_positions(tmp_path: Path) -> None:
    code = CK + 'let a = "aad"\nChaChaPoly.seal(m, using: k, authenticating: a)\n'
    assert scanned_sites(tmp_path, code)[0].arguments == (
        None,
        None,
        None,
        Literal("aad"),
    )


def test_unknown_label_keeps_written_position(tmp_path: Path) -> None:
    code = CK + 'ChaChaPoly.seal(m, other: "x")\n'
    assert scanned_sites(tmp_path, code)[0].arguments == (None, Literal("x"))


def test_trailing_closures_follow_the_arguments(tmp_path: Path) -> None:
    code = CC + "CCCrypt(1) { x in x }\n"
    assert scanned_sites(tmp_path, code)[0].arguments == (Literal(1),)


def test_implicit_member_argument(tmp_path: Path) -> None:
    code = CK + "let k = SymmetricKey(size: .bits256)\n"
    sites = scanned_sites(tmp_path, code)
    assert [(s.text, s.target.name) for s in sites] == [
        ("SymmetricKey", "SymmetricKey"),
        (".bits256", "SymmetricKeySize.bits256"),
    ]
    assert sites[0].arguments == (SiteValue(1),)


def test_implicit_member_of_a_c_function(tmp_path: Path) -> None:
    code = SEC + "SecKeyCreateSignature(k, .ecdsaSignatureMessageX962SHA256, d, &e)\n"
    sites = scanned_sites(tmp_path, code)
    assert [(s.text, s.target.name) for s in sites] == [
        ("SecKeyCreateSignature", "SecKeyCreateSignature"),
        (
            ".ecdsaSignatureMessageX962SHA256",
            "SecKeyAlgorithm.ecdsaSignatureMessageX962SHA256",
        ),
    ]
    assert sites[0].arguments == (None, SiteValue(1))


def test_implicit_member_contexts(tmp_path: Path) -> None:
    code = CK + (
        "let s: SymmetricKeySize = .bits128\n"
        "var t = SymmetricKeySize.bits256\n"
        "func f(x: SymmetricKeySize) -> SymmetricKeySize {\n"
        "  t = .bits128\n"
        "  if x == .bits128 || .bits256 != x {}\n"
        "  switch x {\n  case .bits256: break\n  default: break\n  }\n"
        "  return .bits256\n"
        "}\n"
    )
    assert [text for text, _ in names_of(tmp_path, code)] == [
        "SymmetricKeySize",
        ".bits128",
        "SymmetricKeySize.bits256",
        "SymmetricKeySize",
        "SymmetricKeySize",
        ".bits128",
        ".bits128",
        ".bits256",
        ".bits256",
        ".bits256",
    ]


def test_implicit_member_in_if_case(tmp_path: Path) -> None:
    code = CK + (
        "func f(x: SymmetricKeySize?) {\n"
        "  if case .bits128 = x {}\n"
        "  guard case .some(.bits256) = x else { return }\n"
        "}\n"
    )
    assert names_of(tmp_path, code) == [
        ("SymmetricKeySize", "SymmetricKeySize"),
        (".bits128", "SymmetricKeySize.bits128"),
        (".bits256", "SymmetricKeySize.bits256"),
    ]


def test_self_names_the_enclosing_type(tmp_path: Path) -> None:
    code = SEC + (
        "struct S {\n"
        "  static let alg = SecKeyAlgorithm.ecdsaSignatureMessageX962SHA256\n"
        "  func g(k: SecKey) { _ = SecKeyCreateSignature(k, Self.alg, d, nil) }\n"
        "}\n"
    )
    sites = scanned_sites(tmp_path, code)
    call = site(sites, "SecKeyCreateSignature")
    assert call.arguments == (None, SiteValue(0))
    assert sites[0].target.name == "SecKeyAlgorithm.ecdsaSignatureMessageX962SHA256"


def test_implicit_member_without_context_is_not_resolved(tmp_path: Path) -> None:
    code = CK + "f(.bits256)\nlet x = .bits128\n"
    assert names_of(tmp_path, code) == []


def test_contextual_init(tmp_path: Path) -> None:
    code = CK + "let k: SymmetricKey = .init(size: .bits128)\n"
    sites = scanned_sites(tmp_path, code)
    assert [(s.text, s.target.name, s.construction) for s in sites] == [
        ("SymmetricKey", "SymmetricKey", False),
        (".init", "SymmetricKey", True),
        (".bits128", "SymmetricKeySize.bits128", False),
    ]
    assert sites[1].arguments == (SiteValue(2),)


def test_implicit_init_argument(tmp_path: Path) -> None:
    code = CK + "AES.GCM.seal(m, using: .init(size: .bits128))\n"
    assert [(s.text, s.target.name) for s in scanned_sites(tmp_path, code)] == [
        ("AES.GCM.seal", "AES.GCM.seal"),
        (".init", "SymmetricKey"),
        (".bits128", "SymmetricKeySize.bits128"),
    ]


def test_conversions_carry_values(tmp_path: Path) -> None:
    code = CC + (
        "CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES), "
        "UInt32(kCCKeySizeAES256), Int(16))\n"
    )
    sites = scanned_sites(tmp_path, code)
    assert [s.target.name for s in sites] == [
        "CCCrypt",
        "kCCEncrypt",
        "kCCAlgorithmAES",
        "kCCKeySizeAES256",
    ]
    assert sites[0].arguments == (
        SiteValue(1),
        SiteValue(2),
        SiteValue(3),
        Literal(16),
    )


def test_converted_constant_in_a_name(tmp_path: Path) -> None:
    code = CC + (
        "func f() {\n  let a: CCAlgorithm = UInt32(kCCAlgorithmAES)\n"
        "  CCCrypt(op, a)\n}\n"
    )
    sites = scanned_sites(tmp_path, code)
    assert site(sites, "CCCrypt").arguments == (None, SiteValue(0))


def test_conversions_carry_no_call_results(tmp_path: Path) -> None:
    # `Data(SHA256.hash(…))` is the digest's bytes, not the hash call: the
    # call's facts are no facts of the call it is passed to.
    code = CK + (
        "func f(k: P256.Signing.PrivateKey) {\n"
        "  let h = SHA256.hash(data: d)\n"
        "  _ = k.signature(for: Data(SHA256.hash(data: d)))\n"
        "  _ = k.signature(for: Data(h))\n"
        "}\n"
    )
    sites = scanned_sites(tmp_path, code)
    signatures = [s for s in sites if s.target.name.endswith(".signature")]
    assert [s.arguments for s in signatures] == [(), ()]


def test_labeled_conversion_is_not_a_conversion(tmp_path: Path) -> None:
    code = CC + "CCCrypt(Thing(x: kCCEncrypt))\n"
    assert scanned_sites(tmp_path, code)[0].arguments == ()


def test_metatype_argument(tmp_path: Path) -> None:
    code = CK + (
        "func f(secret: SharedSecret) {\n"
        "  _ = secret.hkdfDerivedSymmetricKey(using: SHA256.self, salt: s, "
        "sharedInfo: i, outputByteCount: 32)\n}\n"
    )
    sites = scanned_sites(tmp_path, code)
    assert [s.target.name for s in sites] == [
        "SharedSecret",
        "SharedSecret.hkdfDerivedSymmetricKey",
        "SHA256",
    ]
    assert sites[1].arguments == (SiteValue(2), None, None, Literal(32))


def test_receiver_site(tmp_path: Path) -> None:
    code = CK + "let k = P256.Signing.PrivateKey()\nlet p = k.publicKey\n"
    sites = scanned_sites(tmp_path, code)
    assert sites[1].receiver == SiteValue(0)


def test_security_attribute_dictionary(tmp_path: Path) -> None:
    code = SEC + (
        "func f() {\n"
        "  let a: [String: Any] = [kSecAttrKeyType as String: "
        "kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits as String: 256]\n"
        "  SecKeyCreateRandomKey(a as CFDictionary, &e)\n}\n"
    )
    sites = scanned_sites(tmp_path, code)
    assert [s.target.name for s in sites] == [
        "kSecAttrKeyType",
        "kSecAttrKeyTypeECSECPrimeRandom",
        "kSecAttrKeySizeInBits",
        "SecKeyCreateRandomKey",
    ]
    assert sites[3].arguments == (
        ObjectValue(
            (("kSecAttrKeyType", SiteValue(1)), ("kSecAttrKeySizeInBits", Literal(256)))
        ),
    )


def test_cfstring_keys(tmp_path: Path) -> None:
    code = SEC + "SecItemAdd([kSecClass: kSecClassKey] as CFDictionary, nil)\n"
    sites = scanned_sites(tmp_path, code)
    assert sites[0].arguments == (ObjectValue((("kSecClass", SiteValue(2)),)),)


def test_nested_dictionary(tmp_path: Path) -> None:
    code = SEC + (
        "SecItemAdd([kSecPrivateKeyAttrs as String: "
        "[kSecAttrIsPermanent as String: true]] as CFDictionary, nil)\n"
    )
    sites = scanned_sites(tmp_path, code)
    assert sites[0].arguments == (
        ObjectValue(
            (("kSecPrivateKeyAttrs", ObjectValue((("kSecAttrIsPermanent", None),))),)
        ),
    )


def test_other_keys_left_out(tmp_path: Path) -> None:
    code = SEC + (
        "func f(k: String) {\n"
        '  SecItemAdd(["type": x, k: y, kSecClass: kSecClassKey] as CFDictionary, '
        "nil)\n"
        '  SecItemAdd(["type": x] as CFDictionary, nil)\n}\n'
    )
    sites = scanned_sites(tmp_path, code)
    assert sites[0].arguments == (ObjectValue((("kSecClass", SiteValue(2)),)),)
    assert sites[3].arguments == ()


def test_mutated_dictionary_not_known(tmp_path: Path) -> None:
    for change in (
        "q[kSecAttrKeySizeInBits as String] = 1024",
        "q.merge(other) { a, b in b }",
        "q.updateValue(1024, forKey: k)",
        "q.removeValue(forKey: k)",
        "g(&q)",
    ):
        code = SEC + (
            "func f() {\n  var q = [kSecAttrKeySizeInBits as String: 256]\n"
            f"  {change}\n  SecKeyCreateRandomKey(q as CFDictionary, nil)\n}}\n"
        )
        sites = scanned_sites(tmp_path, code)
        assert site(sites, "SecKeyCreateRandomKey").arguments == (), change


def test_flags(tmp_path: Path) -> None:
    code = CC + "CCCrypt(o, a, CCOptions(kCCOptionPKCS7Padding | kCCOptionECBMode))\n"
    sites = scanned_sites(tmp_path, code)
    assert sites[0].arguments == (
        None,
        None,
        ArrayValue((SiteValue(1), SiteValue(2))),
    )


def test_option_set_literal(tmp_path: Path) -> None:
    code = SEC + (
        "SecAccessControlCreateWithFlags(nil, p, [.privateKeyUsage, .biometryAny], "
        "nil)\n"
    )
    sites = scanned_sites(tmp_path, code)
    assert [s.text for s in sites] == [
        "SecAccessControlCreateWithFlags",
        ".privateKeyUsage",
        ".biometryAny",
    ]
    assert sites[0].arguments == (None, None, ArrayValue((SiteValue(1), SiteValue(2))))


def test_field_write_carries_the_value(tmp_path: Path) -> None:
    data_code = CK + "func f(k: SymmetricKey) { k.bitCount = 128 }\n"
    sites = scanned_sites(tmp_path, data_code)
    assert [(s.text, s.arguments) for s in sites] == [
        ("SymmetricKey", ()),
        ("k.bitCount", (Literal(128),)),
    ]


def test_let_property_set_to_a_library_constant(tmp_path: Path) -> None:
    code = SEC + (
        "struct S {\n"
        "  private static let algorithm =\n"
        "    SecKeyAlgorithm.ecdsaSignatureMessageX962SHA256\n"
        "  let other = SecKeyAlgorithm.ecdsaSignatureMessageX962SHA256\n"
        "  var changing = SecKeyAlgorithm.ecdsaSignatureMessageX962SHA256\n"
        "  func f(k: SecKey) {\n"
        "    SecKeyCreateSignature(k, algorithm, d, nil)\n"
        "    SecKeyCreateSignature(k, S.algorithm, d, nil)\n"
        "    SecKeyCreateSignature(k, other, d, nil)\n"
        "    SecKeyCreateSignature(k, changing, d, nil)\n"
        "  }\n"
        "}\n"
    )
    sites = scanned_sites(tmp_path, code)
    calls = [s for s in sites if s.target.name == "SecKeyCreateSignature"]
    assert [c.arguments for c in calls] == [
        (None, SiteValue(0)),
        (None, SiteValue(0)),
        (None, SiteValue(1)),
        (),
    ]


def test_elements_of_an_annotated_array(tmp_path: Path) -> None:
    code = SEC + (
        "let a: [SecKeyAlgorithm] = [.ecdsaSignatureMessageX962SHA256]\n"
        "let b: [SecKeyAlgorithm]? = [.ecdsaSignatureMessageX962SHA256]\n"
    )
    assert [name for _, name in names_of(tmp_path, code)] == [
        "SecKeyAlgorithm",
        "SecKeyAlgorithm.ecdsaSignatureMessageX962SHA256",
        "SecKeyAlgorithm",
        "SecKeyAlgorithm.ecdsaSignatureMessageX962SHA256",
    ]
