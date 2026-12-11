from pathlib import Path
from typing import Any

from cryptogrep.catalog import Catalog
from cryptogrep.languages import load_plugin
from cryptogrep.model import LocalOrigin, SourceFile


def ref(module: str, name: str) -> dict[str, str]:
    return {"module": module, "name": name}


BLOCK = ref("crypto/cipher", "Block")
AEAD = ref("crypto/cipher", "AEAD")
HASH = ref("hash", "Hash")
TYPED: dict[str, Any] = {
    "library": "crypto",
    "version": 3,
    "modules": {
        "crypto/aes": {
            "version": "go1",
            "symbols": ["NewCipher"],
            "returns": {"NewCipher": [BLOCK, None]},
        },
        "crypto/cipher": {
            "version": "go1",
            "symbols": [
                "AEAD",
                "AEAD.Open",
                "AEAD.Seal",
                "Block",
                "Block.Encrypt",
                "NewGCM",
            ],
            "types": {"AEAD": [], "Block": []},
            "returns": {"NewGCM": [AEAD, None]},
        },
        "crypto/sha256": {
            "version": "go1",
            "symbols": ["New"],
            "returns": {"New": [HASH]},
        },
        "hash": {
            "version": "go1",
            "symbols": ["Hash", "Hash.Sum", "Hash.Write"],
            "types": {"Hash": []},
        },
        "crypto/rsa": {
            "version": "go1",
            "symbols": ["PrivateKey", "PublicKey", "PublicKey.N"],
            "types": {"PrivateKey": [], "PublicKey": []},
            "fields": {
                "PrivateKey.PublicKey": ref("crypto/rsa", "PublicKey"),
                "PublicKey.N": ref("math/big", "Int"),
            },
        },
        "crypto/tls": {
            "version": "go1",
            "symbols": [
                "Certificate",
                "Certificate.PrivateKey",
                "Config",
                "Config.Certificates",
                "Config.InsecureSkipVerify",
                "VersionTLS10",
            ],
            "types": {"Certificate": [], "Config": []},
            "fields": {"Config.Rand": ref("io", "Reader")},
        },
    },
}
IMPORTS = (
    "package main\n"
    "import (\n"
    '  "crypto/aes"\n  "crypto/cipher"\n  "crypto/rsa"\n'
    '  "crypto/sha256"\n  "crypto/tls"\n  "hash"\n'
    ")\n"
)


def sites(tmp_path: Path, body: str) -> list[tuple[str, str]]:
    source = tmp_path / "main.go"
    source.write_text(IMPORTS + body)
    catalog = Catalog()
    catalog.add_symbols(TYPED, "test")
    result = load_plugin("go").scan_file(SourceFile(source, LocalOrigin()), catalog)
    return [(site.text, site.target.name) for site in result.sites]


def test_receiver_types_come_from_catalog_return_types(tmp_path: Path) -> None:
    body = (
        "func f(key []byte) {\n"
        "  block, err := aes.NewCipher(key)\n"
        "  aead, _ := cipher.NewGCM(block)\n"
        "  aead.Seal(nil, nil, nil, nil)\n"
        "  block.Encrypt(dst, src)\n"
        "  err.Error()\n"
        "}\n"
    )
    assert sites(tmp_path, body) == [
        ("aes.NewCipher", "NewCipher"),
        ("cipher.NewGCM", "NewGCM"),
        ("aead.Seal", "AEAD.Seal"),
        ("block.Encrypt", "Block.Encrypt"),
    ]


def test_receiver_types_come_from_declarations(tmp_path: Path) -> None:
    body = (
        "var global cipher.AEAD\n"
        "func f(b cipher.Block, h *hash.Hash) {\n"
        "  var a cipher.AEAD\n"
        "  a.Open(nil, nil, nil, nil)\n"
        "  b.Encrypt(dst, src)\n"
        "  h.Sum(nil)\n"
        "  global.Seal(nil, nil, nil, nil)\n"
        "  h.Write(nil)\n"
        "  h.Reset()\n"
        "}\n"
    )
    # `Hash.Reset` is not in the catalog, so it is not reported.
    assert sites(tmp_path, body) == [
        ("cipher.AEAD", "AEAD"),
        ("cipher.Block", "Block"),
        ("hash.Hash", "Hash"),
        ("cipher.AEAD", "AEAD"),
        ("a.Open", "AEAD.Open"),
        ("b.Encrypt", "Block.Encrypt"),
        ("h.Sum", "Hash.Sum"),
        ("global.Seal", "AEAD.Seal"),
        ("h.Write", "Hash.Write"),
    ]


def test_chained_calls_and_conversions(tmp_path: Path) -> None:
    body = "func f(x any) {\n  sha256.New().Sum(nil)\n  cipher.AEAD(x).Seal(nil)\n}\n"
    assert sites(tmp_path, body) == [
        ("sha256.New", "New"),
        ("sha256.New().Sum", "Hash.Sum"),
        ("cipher.AEAD", "AEAD"),
        ("cipher.AEAD(x).Seal", "AEAD.Seal"),
    ]


def test_struct_fields_local_functions_and_embedding(tmp_path: Path) -> None:
    body = (
        "type box struct {\n  aead cipher.AEAD\n  cipher.Block\n}\n"
        "func newAEAD() (cipher.AEAD, error) { return nil, nil }\n"
        "func (b *box) hasher() hash.Hash { return nil }\n"
        "func (b *box) f() {\n"
        "  b.aead.Seal(nil, nil, nil, nil)\n"
        "  b.Encrypt(dst, src)\n"
        "  b.Block.Encrypt(dst, src)\n"
        "  b.hasher().Sum(nil)\n"
        "  a, _ := newAEAD()\n"
        "  a.Open(nil, nil, nil, nil)\n"
        "  (&box{}).aead.Open(nil, nil, nil, nil)\n"
        "}\n"
    )
    assert sites(tmp_path, body) == [
        ("cipher.AEAD", "AEAD"),
        ("cipher.Block", "Block"),
        ("cipher.AEAD", "AEAD"),
        ("hash.Hash", "Hash"),
        ("b.aead.Seal", "AEAD.Seal"),
        ("b.Encrypt", "Block.Encrypt"),
        ("b.Block.Encrypt", "Block.Encrypt"),
        ("b.hasher().Sum", "Hash.Sum"),
        ("a.Open", "AEAD.Open"),
        ("(&box{}).aead.Open", "AEAD.Open"),
    ]


def test_embedding_through_local_types(tmp_path: Path) -> None:
    body = (
        "type outer struct {\n  inner\n}\n"
        "type inner struct {\n  cipher.AEAD\n}\n"
        "type loop struct {\n  *loop\n}\n"
        "func f(o outer, l loop) {\n"
        "  o.Seal(nil, nil, nil, nil)\n"
        "  o.inner.Open(nil, nil, nil, nil)\n"
        "  l.Seal(nil, nil, nil, nil)\n"
        "}\n"
    )
    assert sites(tmp_path, body) == [
        ("cipher.AEAD", "AEAD"),
        ("o.Seal", "AEAD.Seal"),
        ("o.inner.Open", "AEAD.Open"),
    ]


def test_types_declared_in_functions(tmp_path: Path) -> None:
    body = (
        "func f() {\n"
        "  type box struct {\n    a cipher.AEAD\n  }\n"
        "  var b box\n"
        "  b.a.Seal(nil, nil, nil, nil)\n"
        "}\n"
        "func g(b box) {\n  b.a.Seal(nil, nil, nil, nil)\n}\n"
    )
    assert sites(tmp_path, body) == [
        ("cipher.AEAD", "AEAD"),
        ("b.a.Seal", "AEAD.Seal"),
    ]


def test_nested_elided_literals(tmp_path: Path) -> None:
    body = (
        "func f(k any) {\n"
        "  _ = [][]tls.Certificate{{{PrivateKey: k}}}\n"
        '  _ = map[string][]*tls.Certificate{"a": {{PrivateKey: k}}}\n'
        "}\n"
    )
    assert sites(tmp_path, body) == [
        ("tls.Certificate", "Certificate"),
        ("PrivateKey", "Certificate.PrivateKey"),
        ("tls.Certificate", "Certificate"),
        ("PrivateKey", "Certificate.PrivateKey"),
    ]


def test_struct_literal_fields_and_field_writes(tmp_path: Path) -> None:
    body = (
        "func f(k any) *tls.Config {\n"
        "  c := &tls.Config{\n"
        "    InsecureSkipVerify: true,\n"
        "    MinVersion: tls.VersionTLS10,\n"
        "    Certificates: []tls.Certificate{{PrivateKey: k}},\n"
        "    Rand: nil,\n"
        "  }\n"
        "  c.InsecureSkipVerify = false\n"
        "  return c\n"
        "}\n"
    )
    assert sites(tmp_path, body) == [
        ("tls.Config", "Config"),
        ("tls.Config", "Config"),
        ("InsecureSkipVerify", "Config.InsecureSkipVerify"),
        ("tls.VersionTLS10", "VersionTLS10"),
        ("Certificates", "Config.Certificates"),
        ("tls.Certificate", "Certificate"),
        ("PrivateKey", "Certificate.PrivateKey"),
        ("c.InsecureSkipVerify", "Config.InsecureSkipVerify"),
    ]


def test_unreported_fields_still_type_chains(tmp_path: Path) -> None:
    body = "func f(k *rsa.PrivateKey) {\n  _ = k.PublicKey.N\n}\n"
    assert sites(tmp_path, body) == [
        ("rsa.PrivateKey", "PrivateKey"),
        ("k.PublicKey.N", "PublicKey.N"),
    ]


def test_scopes_closures_and_type_switches(tmp_path: Path) -> None:
    body = (
        "func f(x any, b cipher.Block) {\n"
        "  if a, ok := x.(cipher.AEAD); ok {\n"
        "    go func() { a.Seal(nil, nil, nil, nil) }()\n"
        "  }\n"
        "  switch v := x.(type) {\n"
        "  case cipher.Block:\n"
        "    v.Encrypt(dst, src)\n"
        "  case cipher.AEAD, hash.Hash:\n"
        "    v.Seal(nil, nil, nil, nil)\n"
        "  }\n"
        "  {\n    b := unknown()\n    b.Encrypt(dst, src)\n  }\n"
        "  sha256.New().Sum(nil)\n"
        "}\n"
    )
    assert sites(tmp_path, body) == [
        ("cipher.Block", "Block"),
        ("cipher.AEAD", "AEAD"),
        ("a.Seal", "AEAD.Seal"),
        ("cipher.Block", "Block"),
        ("v.Encrypt", "Block.Encrypt"),
        ("cipher.AEAD", "AEAD"),
        ("hash.Hash", "Hash"),
        ("sha256.New", "New"),
        ("sha256.New().Sum", "Hash.Sum"),
    ]


def test_locals_shadow_packages(tmp_path: Path) -> None:
    body = (
        "func f(sha256 cipher.Block) {\n"
        "  sha256.New()\n"
        "  for _, aes := range list {\n    aes.NewCipher(nil)\n  }\n"
        "  select {\n  case aes := <-ch:\n    aes.NewCipher(nil)\n  }\n"
        "}\n"
        "func g() (sha256 cipher.Block) {\n  sha256.New()\n  return\n}\n"
        "var h = func() (aes cipher.Block) {\n  aes.NewCipher(nil)\n  return\n}\n"
    )
    # Only the parameters' and results' types are reported.
    assert sites(tmp_path, body) == [("cipher.Block", "Block")] * 3


def test_named_results_are_typed(tmp_path: Path) -> None:
    body = "func f() (h hash.Hash, err error) {\n  h.Write(nil)\n  return\n}\n"
    assert sites(tmp_path, body) == [("hash.Hash", "Hash"), ("h.Write", "Hash.Write")]


def test_dot_imported_values(tmp_path: Path) -> None:
    source = tmp_path / "main.go"
    source.write_text(
        'package main\nimport (\n  "crypto/hmac"\n  . "crypto/sha256"\n)\n'
        "func f(k []byte) {\n  hmac.New(New, k)\n  _ = x{Rand: 1}\n}\n"
    )
    catalog = Catalog()
    catalog.add_symbols(TYPED, "test")
    result = load_plugin("go").scan_file(SourceFile(source, LocalOrigin()), catalog)
    assert [s.text for s in result.sites] == ["hmac.New", "New"]


def test_type_parameters_shadow_dot_imports(tmp_path: Path) -> None:
    source = tmp_path / "main.go"
    source.write_text(
        'package main\nimport . "crypto/cipher"\n'
        "type box[Block any] struct {\n  b Block\n}\n"
        "func f[Block any](b Block) Block {\n  b.Encrypt(nil, nil)\n  return b\n}\n"
        "func (x *box[Block]) m(b Block) {\n  b.Encrypt(nil, nil)\n}\n"
        "func (x *box[T]) n() {\n  x.b.Encrypt(nil, nil)\n}\n"
        "func g(b Block) {\n  f[Block](b).Encrypt(nil, nil)\n  b.Encrypt(nil, nil)\n}\n"
    )
    catalog = Catalog()
    catalog.add_symbols(TYPED, "test")
    result = load_plugin("go").scan_file(SourceFile(source, LocalOrigin()), catalog)
    # Only `g` names the dot-imported `Block`: in its parameter and as a type
    # argument.
    assert [s.text for s in result.sites] == ["Block", "Block", "b.Encrypt"]


def test_type_references_in_declarations(tmp_path: Path) -> None:
    body = (
        "var b cipher.Block\n"
        "var _ cipher.AEAD = (*x)(nil)\n"
        "const (\n"
        "  a tls.CurveID = 1\n"
        "  c\n"
        ")\n"
    )
    # The repeated type of `c` is not written, so it is not reported.
    assert sites(tmp_path, body) == [
        ("cipher.Block", "Block"),
        ("cipher.AEAD", "AEAD"),
        ("tls.CurveID", "CurveID"),
    ]


def test_type_references_in_signatures(tmp_path: Path) -> None:
    body = (
        "func f[T cipher.Block](a map[string]*rsa.PublicKey, c chan<- cipher.AEAD,"
        " fn func(cipher.Block) cipher.Stream) cipher.AEAD {\n"
        "  return nil\n"
        "}\n"
    )
    assert sites(tmp_path, body) == [
        ("cipher.Block", "Block"),
        ("rsa.PublicKey", "PublicKey"),
        ("cipher.AEAD", "AEAD"),
        ("cipher.Block", "Block"),
        ("cipher.Stream", "Stream"),
        ("cipher.AEAD", "AEAD"),
    ]


def test_type_references_in_type_declarations(tmp_path: Path) -> None:
    body = (
        'type s struct {\n  cipher.AEAD\n  k *rsa.PrivateKey `json:"k"`\n  n other\n}\n'
        "type other struct{}\n"
        "type I interface {\n"
        "  cipher.AEAD\n"
        "  M(cipher.Block) (cipher.Stream, error)\n"
        "}\n"
        "type G[T cipher.Block] struct{ t T }\n"
        "type A = tls.Config\n"
    )
    assert sites(tmp_path, body) == [
        ("cipher.AEAD", "AEAD"),
        ("rsa.PrivateKey", "PrivateKey"),
        ("cipher.AEAD", "AEAD"),
        ("cipher.Block", "Block"),
        ("cipher.Stream", "Stream"),
        ("cipher.Block", "Block"),
        ("tls.Config", "Config"),
    ]


def test_type_references_in_expressions(tmp_path: Path) -> None:
    body = (
        "func f(x any, k kdf) {\n"
        "  _ = new(tls.Config)\n"
        "  _ = make([]tls.Certificate, 0)\n"
        "  _ = x.(cipher.AEAD)\n"
        "  switch v := x.(type) {\n"
        "  case cipher.AEAD, nil:\n"
        "    _ = v\n"
        "  }\n"
        "  _ = &tls.Config{}\n"
        "  _ = []tls.Certificate{{}}\n"
        "  k.F[cipher.Block](x)\n"
        "  _ = [sha256.Size]byte{}\n"
        "}\n"
    )
    assert sites(tmp_path, body) == [
        ("tls.Config", "Config"),
        ("tls.Certificate", "Certificate"),
        ("cipher.AEAD", "AEAD"),
        ("cipher.AEAD", "AEAD"),
        ("tls.Config", "Config"),
        ("tls.Certificate", "Certificate"),
        ("cipher.Block", "Block"),
        ("sha256.Size", "Size"),
    ]


def test_conversions_are_reported_once(tmp_path: Path) -> None:
    body = "func f() {\n  _ = cipher.AEAD(nil)\n  _ = (*rsa.PublicKey)(nil)\n}\n"
    assert sites(tmp_path, body) == [
        ("cipher.AEAD", "AEAD"),
        ("rsa.PublicKey", "PublicKey"),
    ]


def test_local_and_builtin_types_are_not_reported(tmp_path: Path) -> None:
    body = (
        "type myType struct{}\n"
        "type sealer struct{}\n"
        "var x myType\n"
        "var e error\n"
        "func (s *sealer) m(b []byte) map[string]int { return nil }\n"
    )
    assert sites(tmp_path, body) == []


def test_type_references_with_dot_imports(tmp_path: Path) -> None:
    source = tmp_path / "main.go"
    source.write_text(
        'package main\nimport . "crypto/cipher"\n'
        "func g(b Block) Stream { return nil }\n"
    )
    catalog = Catalog()
    catalog.add_symbols(TYPED, "test")
    result = load_plugin("go").scan_file(SourceFile(source, LocalOrigin()), catalog)
    assert [(site.text, site.target.name) for site in result.sites] == [
        ("Block", "Block"),
        ("Stream", "Stream"),
    ]


def test_local_types_declared_from_catalog_types_are_not_reported(
    tmp_path: Path,
) -> None:
    body = "type K *rsa.PublicKey\ntype A = hash.Hash\nfunc f(k K, a A) {}\n"
    assert sites(tmp_path, body) == [
        ("rsa.PublicKey", "PublicKey"),
        ("hash.Hash", "Hash"),
    ]


def test_uses_of_local_types_declared_from_catalog_types(tmp_path: Path) -> None:
    # As in go-ethereum's `type Secp256k1 ecdsa.PublicKey` and smallstep's
    # `type sshTestModifier ssh.Certificate`: uses of the local name are not
    # reported, but members still resolve through it.
    body = (
        "type Pub rsa.PublicKey\n"
        "type Cfg = tls.Config\n"
        "func (v Pub) m() {}\n"
        "func f(p *Pub, c Cfg) []Pub {\n"
        "  _ = (*Pub)(p)\n"
        "  var q Pub\n"
        "  _ = map[string]Cfg{}\n"
        "  _ = q.N\n"
        "  c.InsecureSkipVerify = true\n"
        "  return nil\n"
        "}\n"
    )
    assert sites(tmp_path, body) == [
        ("rsa.PublicKey", "PublicKey"),
        ("tls.Config", "Config"),
        ("q.N", "PublicKey.N"),
        ("c.InsecureSkipVerify", "Config.InsecureSkipVerify"),
    ]


def test_instantiated_local_types_declared_from_catalog_types(tmp_path: Path) -> None:
    source = tmp_path / "main.go"
    source.write_text(
        'package main\nimport "crypto/cipher"\n'
        "type B[T any] cipher.Block\n"
        "func f(x any) {\n  _ = B[int](x)\n}\n"
    )
    catalog = Catalog()
    catalog.add_symbols(TYPED, "test")
    result = load_plugin("go").scan_file(SourceFile(source, LocalOrigin()), catalog)
    assert [s.text for s in result.sites] == ["cipher.Block"]


def test_parameter_names_do_not_hide_packages_in_the_signature(tmp_path: Path) -> None:
    # A parameter's scope is the function body, not the rest of the signature.
    body = (
        "type t struct{}\n"
        "func f(cipher int, b cipher.Block) {\n  b.Encrypt(nil, nil)\n}\n"
        "func g(hash int) (h hash.Hash) {\n  h.Write(nil)\n  return\n}\n"
        "func (cipher *t) m(b cipher.Block) {\n  b.Encrypt(nil, nil)\n}\n"
        "func k(b cipher.Block) {\n"
        "  _ = func(cipher int) cipher.Block { return b }\n"
        "}\n"
    )
    assert sites(tmp_path, body) == [
        ("cipher.Block", "Block"),
        ("b.Encrypt", "Block.Encrypt"),
        ("hash.Hash", "Hash"),
        ("h.Write", "Hash.Write"),
        ("cipher.Block", "Block"),
        ("b.Encrypt", "Block.Encrypt"),
        ("cipher.Block", "Block"),
        ("cipher.Block", "Block"),
    ]
