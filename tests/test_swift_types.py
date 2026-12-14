from pathlib import Path

from swift_catalog import names_of, scanned_sites, sites_of

from cryptogrep.model import SiteValue

CK = "import CryptoKit\n"


def test_static_call_and_result(tmp_path: Path) -> None:
    code = CK + "let b = AES.GCM.seal(m, using: k)\nlet c = b.combined\n"
    assert names_of(tmp_path, code) == [
        ("AES.GCM.seal", "AES.GCM.seal"),
        ("b.combined", "AES.GCM.SealedBox.combined"),
    ]


def test_annotated_result_is_a_type_reference(tmp_path: Path) -> None:
    code = CK + "let d: SHA256Digest = SHA256.hash(data: x)\n"
    assert names_of(tmp_path, code) == [
        ("SHA256Digest", "SHA256Digest"),
        ("SHA256.hash", "SHA256.hash"),
    ]


def test_nested_types(tmp_path: Path) -> None:
    code = CK + "AES.GCM.seal(m, using: k)\nlet n = AES.GCM.Nonce()\n"
    sites = scanned_sites(tmp_path, code)
    assert [(s.text, s.target.name, s.construction) for s in sites] == [
        ("AES.GCM.seal", "AES.GCM.seal", False),
        ("AES.GCM.Nonce", "AES.GCM.Nonce", True),
    ]


def test_construction_and_methods(tmp_path: Path) -> None:
    code = CK + "var h = SHA256()\nh.update(data: d)\nlet out = h.finalize()\n"
    sites = scanned_sites(tmp_path, code)
    assert [(s.text, s.target.name, s.construction) for s in sites] == [
        ("SHA256", "SHA256", True),
        ("h.update", "SHA256.update", False),
        ("h.finalize", "SHA256.finalize", False),
    ]
    assert sites[1].receiver == SiteValue(0)


def test_init_call_constructs(tmp_path: Path) -> None:
    code = CK + "let h = SHA256.init()\nh.update(data: d)\n"
    sites = scanned_sites(tmp_path, code)
    assert [(s.text, s.target.name, s.construction) for s in sites] == [
        ("SHA256.init", "SHA256", True),
        ("h.update", "SHA256.update", False),
    ]


def test_try_await_optional_transparent(tmp_path: Path) -> None:
    code = CK + (
        "func f() async throws {\n"
        "  let a = try AES.GCM.seal(m, using: k)\n  a.combined\n"
        "  let b = try? AES.GCM.seal(m, using: k)\n  b?.combined\n  b!.combined\n"
        "  let c = try! await AES.GCM.seal(m, using: k)\n  (c).combined\n"
        "}\n"
    )
    assert [name for _, name in names_of(tmp_path, code)] == [
        "AES.GCM.seal",
        "AES.GCM.SealedBox.combined",
        "AES.GCM.seal",
        "AES.GCM.SealedBox.combined",
        "AES.GCM.SealedBox.combined",
        "AES.GCM.seal",
        "AES.GCM.SealedBox.combined",
    ]


def test_annotation_wins(tmp_path: Path) -> None:
    code = CK + "let k: P256.Signing.PrivateKey = make()\nlet p = k.publicKey\n"
    assert names_of(tmp_path, code) == [
        ("P256.Signing.PrivateKey", "P256.Signing.PrivateKey"),
        ("k.publicKey", "P256.Signing.PrivateKey.publicKey"),
    ]


def test_optional_annotation(tmp_path: Path) -> None:
    code = CK + "var k: P256.Signing.PrivateKey? = nil\nlet p = k?.publicKey\n"
    assert [name for _, name in names_of(tmp_path, code)] == [
        "P256.Signing.PrivateKey",
        "P256.Signing.PrivateKey.publicKey",
    ]


def test_if_let_guard_let(tmp_path: Path) -> None:
    code = CK + (
        "func f(o: P256.Signing.PrivateKey?) {\n"
        "  if let k = o { _ = k.publicKey }\n"
        "  if let o { _ = o.publicKey }\n"
        "  guard let g = o, let h = o else { return }\n"
        "  _ = g.publicKey\n  _ = h.publicKey\n"
        "}\n"
    )
    assert names_of(tmp_path, code) == [
        ("P256.Signing.PrivateKey", "P256.Signing.PrivateKey"),
        ("k.publicKey", "P256.Signing.PrivateKey.publicKey"),
        ("o.publicKey", "P256.Signing.PrivateKey.publicKey"),
        ("g.publicKey", "P256.Signing.PrivateKey.publicKey"),
        ("h.publicKey", "P256.Signing.PrivateKey.publicKey"),
    ]


def test_if_let_ends_with_its_branch(tmp_path: Path) -> None:
    code = CK + (
        "func f(o: P256.Signing.PrivateKey?, k: Int) {\n"
        "  if let k = o { }\n  _ = k.publicKey\n}\n"
    )
    assert names_of(tmp_path, code) == [
        ("P256.Signing.PrivateKey", "P256.Signing.PrivateKey")
    ]


def test_casts(tmp_path: Path) -> None:
    code = CK + (
        "let k = x as! SymmetricKey\n_ = k.bitCount\n"
        "if let j = x as? SymmetricKey { _ = j.bitCount }\n"
    )
    assert names_of(tmp_path, code) == [
        ("SymmetricKey", "SymmetricKey"),
        ("k.bitCount", "SymmetricKey.bitCount"),
        ("SymmetricKey", "SymmetricKey"),
        ("j.bitCount", "SymmetricKey.bitCount"),
    ]


def test_cast_to_another_type_keeps_nothing(tmp_path: Path) -> None:
    code = CK + "let k = SymmetricKey(size: s) as? Data\n_ = k?.bitCount\n"
    assert [name for _, name in names_of(tmp_path, code)] == ["SymmetricKey"]


def test_generic_type_arguments(tmp_path: Path) -> None:
    code = CK + "let m = HMAC<SHA256>.authenticationCode(for: d, using: k)\n"
    sites = scanned_sites(tmp_path, code)
    assert [(s.text, s.target.name) for s in sites] == [
        ("SHA256", "SHA256"),
        ("HMAC<SHA256>.authenticationCode", "HMAC.authenticationCode"),
    ]
    assert sites[1].type_arguments == (SiteValue(0),)


def test_generic_construction(tmp_path: Path) -> None:
    code = CK + "var h = HMAC<SHA256>(key: k)\n"
    sites = scanned_sites(tmp_path, code)
    assert [(s.text, s.target.name, s.construction) for s in sites] == [
        ("SHA256", "SHA256", False),
        ("HMAC<SHA256>", "HMAC", True),
    ]
    assert sites[1].type_arguments == (SiteValue(0),)


def test_metatype_is_a_type_reference(tmp_path: Path) -> None:
    code = CK + "let f = SHA256.self\nlet g: SHA256.Type = f\n"
    assert names_of(tmp_path, code) == [("SHA256", "SHA256"), ("SHA256", "SHA256")]


def test_function_value(tmp_path: Path) -> None:
    code = CK + "let f = SHA256.hash\n"
    assert names_of(tmp_path, code) == [("SHA256.hash", "SHA256.hash")]


def test_unknown_receiver_is_not_reported(tmp_path: Path) -> None:
    code = CK + "func f(x: Thing) { _ = x.publicKey; x.update(data: d) }\n"
    assert names_of(tmp_path, code) == []


def test_closure_parameters_unknown(tmp_path: Path) -> None:
    code = CK + (
        "let a = keys.map { k in k.publicKey }\n"
        "let b = keys.map { $0.publicKey }\n"
        "let c = keys.map { (k: P256.Signing.PrivateKey) in k.publicKey }\n"
    )
    assert names_of(tmp_path, code) == [
        ("P256.Signing.PrivateKey", "P256.Signing.PrivateKey"),
        ("k.publicKey", "P256.Signing.PrivateKey.publicKey"),
    ]


def test_closures_see_enclosing_names(tmp_path: Path) -> None:
    code = CK + "let k = P256.Signing.PrivateKey()\nlet f = { k.publicKey }\n"
    assert [name for _, name in names_of(tmp_path, code)] == [
        "P256.Signing.PrivateKey",
        "P256.Signing.PrivateKey.publicKey",
    ]


def test_generic_constraint_types_parameter(tmp_path: Path) -> None:
    for code in (
        "func f<H: HashFunction>(_ t: H.Type) { H.hash(data: d) }\n",
        "func f<H>(_ t: H.Type) where H: HashFunction { H.hash(data: d) }\n",
    ):
        assert names_of(tmp_path, CK + code) == [
            ("HashFunction", "HashFunction"),
            ("H.hash", "HashFunction.hash"),
        ], code


def test_opaque_and_existential_parameters(tmp_path: Path) -> None:
    for code in (
        "func f(_ h: some HashFunction) { h.hash(data: d) }\n",
        "func f(_ h: any HashFunction) { h.hash(data: d) }\n",
    ):
        assert names_of(tmp_path, CK + code) == [
            ("HashFunction", "HashFunction"),
            ("h.hash", "HashFunction.hash"),
        ], code


def test_unconstrained_generic_parameter_shadows(tmp_path: Path) -> None:
    code = CK + "func f<SHA256>(_ t: SHA256) { SHA256.hash(data: d) }\n"
    assert names_of(tmp_path, code) == []


def test_extension_member_from_imported_module(tmp_path: Path) -> None:
    call = "let c = try AES._CBC.encrypt(m, using: k, iv: i)\n"
    assert sites_of(tmp_path, CK + "import _CryptoExtras\n" + call) == [
        ("AES._CBC.encrypt", "AES._CBC.encrypt", ["CryptoKit", "_CryptoExtras"])
    ]
    assert sites_of(tmp_path, CK + call) == []


def test_ternary_and_nil_coalescing(tmp_path: Path) -> None:
    code = CK + (
        "let a = c ? SymmetricKey(size: s) : SymmetricKey(size: t)\n_ = a.bitCount\n"
        "let b = o ?? SymmetricKey(size: s)\n_ = b.bitCount\n"
    )
    assert [name for _, name in names_of(tmp_path, code)] == [
        "SymmetricKey",
        "SymmetricKey",
        "SymmetricKey.bitCount",
        "SymmetricKey",
    ]


def test_local_function_results(tmp_path: Path) -> None:
    code = CK + (
        "func make() -> SymmetricKey { fatalError() }\nlet k = make()\n_ = k.bitCount\n"
    )
    assert names_of(tmp_path, code) == [
        ("SymmetricKey", "SymmetricKey"),
        ("k.bitCount", "SymmetricKey.bitCount"),
    ]


def test_deeply_nested_closures(tmp_path: Path) -> None:
    depth = 5000
    code = CK + "let x = " + "{ " * depth + "SHA256()" + " }" * depth + "\n"
    assert names_of(tmp_path, code) == [("SHA256", "SHA256")]


def test_long_chains(tmp_path: Path) -> None:
    code = CK + "let x = a" + ".b()" * 5000 + "\nlet y = 1" + " + 1" * 5000 + "\n"
    assert names_of(tmp_path, code) == []


def test_every_statement_is_walked(tmp_path: Path) -> None:
    code = CK + (
        "func f() throws {\n"
        "  throw E(SHA256())\n"
        "  for x in [SHA256()] where x != y { _ = SHA256() }\n"
        "  while c { _ = SHA256() }\n"
        "  repeat { _ = SHA256() } while c\n"
        "  do { _ = SHA256() } catch let e as Failure { _ = SHA256() }\n"
        "  defer { _ = SHA256() }\n"
        "  switch x { case y: _ = SHA256()\n  default: _ = SHA256() }\n"
        "  outer: for x in xs { _ = SHA256() }\n"
        '  _ = "\\(SHA256())"\n'
        "}\n"
    )
    assert [name for _, name in names_of(tmp_path, code)] == ["SHA256"] * 12


def test_type_arguments_of_an_annotation(tmp_path: Path) -> None:
    code = CK + "let m: HMAC<SHA256> = x\n"
    sites = scanned_sites(tmp_path, code)
    assert [(s.text, s.target.name) for s in sites] == [
        ("SHA256", "SHA256"),
        ("HMAC<SHA256>", "HMAC"),
    ]
    assert sites[1].type_arguments == (SiteValue(0),)


def test_type_arguments_carry_to_methods_of_the_value(tmp_path: Path) -> None:
    code = CK + (
        "func f(k: SymmetricKey) {\n"
        "  var h = HMAC<SHA256>(key: k)\n"
        "  h.update(data: d)\n"
        "  let m = HMAC<SHA256>.authenticationCode(for: d, using: k)\n"
        "}\n"
    )
    sites = scanned_sites(tmp_path, code)
    names = [s.target.name for s in sites]
    update = sites[names.index("HMAC.update")]
    assert update.type_arguments == (SiteValue(names.index("SHA256")),)


def test_nested_types_keep_the_type_arguments(tmp_path: Path) -> None:
    code = CK + "let m: HMAC<SHA256>.MAC = x\n"
    sites = scanned_sites(tmp_path, code)
    assert [(s.text, s.target.name) for s in sites] == [
        ("SHA256", "SHA256"),
        ("HMAC<SHA256>.MAC", "HMAC.MAC"),
    ]
    assert sites[1].type_arguments == (SiteValue(0),)


def test_type_arguments_carry_to_properties_of_the_value(tmp_path: Path) -> None:
    code = CK + (
        "let m = HMAC<SHA256>.authenticationCode(for: d, using: k)\n"
        "let n = m.byteCount\n"
    )
    sites = scanned_sites(tmp_path, code)
    assert [s.target.name for s in sites] == [
        "SHA256",
        "HMAC.authenticationCode",
        "HMAC.MAC.byteCount",
    ]
    assert sites[2].type_arguments == (SiteValue(0),)


def hash_of_calls(tmp_path: Path, code: str, name: str) -> list[str | None]:
    """The hash type argument of each site of `name`, by its symbol's name."""
    sites = scanned_sites(tmp_path, code)
    found: list[str | None] = []
    for s in sites:
        if s.target.name == name:
            [argument] = s.type_arguments or (None,)
            found.append(None if argument is None else sites[argument.site].text)
    return found


def test_type_arguments_of_a_name_s_annotation(tmp_path: Path) -> None:
    # Annotations of locals, parameters, `inout` parameters, properties and
    # reassigned variables keep their type arguments for the name's methods.
    code = CK + (
        "class S {\n"
        "  var p: HMAC<SHA512>\n"
        "  func f(q: HMAC<SHA256>, r: inout HMAC<SHA256>, k: SymmetricKey) {\n"
        "    var v: HMAC<SHA512> = HMAC(key: k)\n"
        "    v = HMAC(key: k)\n"
        "    v.update(data: d)\n"
        "    q.update(data: d)\n"
        "    r.update(data: d)\n"
        "    p.update(data: d)\n"
        "    self.p.update(data: d)\n"
        "  }\n"
        "}\n"
    )
    assert hash_of_calls(tmp_path, code, "HMAC.update") == ["SHA512", "SHA256"] + [
        "SHA256",
        "SHA512",
        "SHA512",
    ]


def test_type_arguments_of_a_name_s_initial_value(tmp_path: Path) -> None:
    # A `var` that is assigned again keeps its initial value's type.
    code = CK + (
        "func f(k: SymmetricKey) {\n"
        "  var h = HMAC<SHA256>(key: k)\n"
        "  h = HMAC<SHA256>(key: k)\n"
        "  h.update(data: d)\n"
        "}\n"
    )
    assert hash_of_calls(tmp_path, code, "HMAC.update") == ["SHA256"]


def test_a_construction_takes_the_type_arguments_it_is_expected_to_have(
    tmp_path: Path,
) -> None:
    code = CK + "func f(k: SymmetricKey) { let g: HMAC<SHA512> = HMAC(key: k) }\n"
    sites = scanned_sites(tmp_path, code)
    hmacs = [s for s in sites if s.target.name == "HMAC"]
    assert [s.construction for s in hmacs] == [False, True]
    assert hmacs[1].type_arguments == hmacs[0].type_arguments != ()
