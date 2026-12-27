from pathlib import Path

import pytest
from filesystem import symlink

from cryptogrep.build import build_catalog
from cryptogrep.cache import Cache
from cryptogrep.catalog import Catalog
from cryptogrep.languages import load_plugin
from cryptogrep.model import Finding, Syntax
from cryptogrep.scanner import Scanner, create_scanner


@pytest.fixture(scope="module")
def scanner() -> Scanner:
    return create_scanner(["rust"])


def scan(scanner: Scanner, root: Path, source: str) -> list[Finding]:
    path = root / "lib.rs"
    path.write_text(source, encoding="utf-8")
    result = scanner.scan([path])
    assert not result.unreadable
    return result.findings


@pytest.mark.parametrize(
    ("imports", "call"),
    [
        ("", "ring::digest::digest"),
        ("use ring;", "ring::digest::digest"),
        ("use ring::digest;", "digest::digest"),
        ("use ring::digest::digest;", "digest"),
        ("use ring::digest::*;", "digest"),
        ("mod api { pub use ring::digest::*; }", "api::digest"),
        ("use ring::{digest::{*}};", "digest"),
        ("use ::ring::digest::digest as r#fn;", "r#fn"),
        ("use ring::digest as d;", "d::digest"),
        ("use ring::{digest::{self as d, SHA512}};", "d::digest"),
        ("use {ring::digest::digest as f};", "f"),
        ("use ring as r; use r::digest::digest as run;", "run"),
        ("pub extern crate ring as r;", "r::digest::digest"),
        ("mod ring {}", "::ring::digest::digest"),
        ("pub use ring::digest::digest as calc;", "crate::calc"),
        ("", "ring :: /* module */ digest :: digest"),
    ],
)
def test_imports(scanner: Scanner, tmp_path: Path, imports: str, call: str) -> None:
    code = f"{imports}\nfn run_hash() {{ {call}(alg, data); }}"
    (hit,) = scan(scanner, tmp_path, code)
    assert hit.text == call
    assert hit.location.start_line == 2
    assert hit.syntax is Syntax.CALL
    assert (hit.library, hit.module, hit.symbol) == ("ring", "ring/digest", "digest")
    assert hit.columns.algorithm == ""


def test_inline_modules(scanner: Scanner, tmp_path: Path) -> None:
    hits = scan(
        scanner,
        tmp_path,
        """
        mod facade {
            mod inner { pub use sha2::Sha256 as H; }
            pub use self::inner::H as Hash;
            pub mod child {
                use super::Hash;
                fn f() { Hash::digest(data); }
            }
        }
        use crate::facade::Hash as X;
        fn f() { X::digest(data); }
    """,
    )
    assert [h.text for h in hits] == ["Hash::digest", "X::digest"]
    assert all(h.columns.algorithm == "SHA-256" for h in hits)


@pytest.mark.parametrize(
    ("crate", "owner", "algorithm"),
    [
        ("sha2", "Sha224", "SHA-224"),
        ("sha2", "Sha256", "SHA-256"),
        ("sha2", "Sha384", "SHA-384"),
        ("sha2", "Sha512", "SHA-512"),
        ("sha2", "Sha512_224", "SHA-512-224"),
        ("sha2", "Sha512_256", "SHA-512-256"),
        ("sha3", "Sha3_224", "SHA3-224"),
        ("sha3", "Sha3_256", "SHA3-256"),
        ("sha3", "Sha3_384", "SHA3-384"),
        ("sha3", "Sha3_512", "SHA3-512"),
        ("sha3", "Keccak224", "Keccak-224"),
        ("sha3", "Keccak256", "Keccak-256"),
        ("sha3", "Keccak384", "Keccak-384"),
        ("sha3", "Keccak512", "Keccak-512"),
    ],
)
def test_fixed_output_methods(
    scanner: Scanner, tmp_path: Path, crate: str, owner: str, algorithm: str
) -> None:
    hits = scan(
        scanner,
        tmp_path,
        f"""
        use {crate}::{{Digest, {owner} as Hash}};
        fn write(mut h: Hash) {{
            let mut out = {crate}::digest::Output::<Hash>::default();
            h.finalize_into_reset(&mut out);
            h.finalize_into(&mut out);
        }}
        fn read(mut h: Hash) {{
            use {crate}::digest::{{FixedOutput, FixedOutputReset}};
            let _ = h.finalize_fixed_reset();
            let _ = h.finalize_fixed();
        }}
        """,
    )
    assert [(h.module, h.symbol, h.columns.algorithm) for h in hits] == [
        (crate, f"{owner}::{method}", algorithm)
        for method in (
            "finalize_into_reset",
            "finalize_into",
            "finalize_fixed_reset",
            "finalize_fixed",
        )
    ]


@pytest.mark.parametrize("relative", ["api.rs", "api/mod.rs"])
def test_cache_tracks_modules(scanner: Scanner, tmp_path: Path, relative: str) -> None:
    root = tmp_path / "lib.rs"
    root.write_text("mod api; use api::H; fn f() { H::digest(data); }")
    other = tmp_path / relative
    other.parent.mkdir(exist_ok=True)
    with Cache(tmp_path / "cache.db") as cache:
        assert not scanner.scan([root], cache).findings
        for size in (256, 512):
            other.write_text(f"pub use sha2::Sha{size} as H;")
            (hit,) = scanner.scan([root], cache).findings
            assert hit.columns.algorithm == f"SHA-{size}"
            assert hit.location.path == root
        other.unlink()
        assert not scanner.scan([root], cache).findings


def test_does_not_follow_module_symlinks(scanner: Scanner, tmp_path: Path) -> None:
    target = tmp_path / "other.rs"
    target.write_text("pub use sha2::Sha256 as H;")
    symlink(tmp_path / "api.rs", target)
    assert not scan(scanner, tmp_path, "mod api; fn f() { api::H::digest(data); }")


@pytest.mark.parametrize(
    "source",
    [
        "fn f() { Sha256::digest(data); other::Sha256::digest(data); }",
        "mod ring { pub mod digest {} } fn f() { ring::digest::digest(a,b); }",
        "use other::thing as ring; fn f() { ring::digest::digest(a,b); }",
        "use sha2::Sha256; mod inner { fn f() { Sha256::digest(x); } }",
        "use sha2::Sha256; fn f() { struct Sha256; Sha256::digest(x); }",
        "use sha2::Sha256; fn f<Sha256>() { Sha256::digest(x); }",
        "use ring::digest::digest; fn f(digest: F) { digest(x); }",
        "use ring::digest::digest; fn f() { let digest = other; digest(x); }",
        "use ring::digest::digest; fn f() { let g = |digest| digest(x); }",
        "use ring::digest::digest; fn f() { if let Some(digest) = x { digest(y); } }",
        "use ring::digest::digest; fn f() { match x { Some(digest) => digest(y),"
        " _ => () } }",
        "use ring::digest::digest; fn f() { for digest in fs { digest(x); } }",
        "use ring::digest::digest; fn f() { fn digest() {} digest(); }",
        "use ring::digest::digest as _; fn f() { digest(x); }",
        "use a::H; mod a { pub use crate::b::H; } mod b { pub use crate::a::H; }"
        " fn f() { H::digest(x); }",
        "use sha2::Sha256; fn f() { foo!(Sha256::digest(data)); }",
        "use ring::digest::*; fn digest() {} fn f() { digest(); }",
        "mod api { use ring::digest::*; } fn f() { api::digest(x); }",
        "use self::*; fn f() { missing(); }",
        "use other::Sha256; use sha2::*; fn f() { Sha256::digest(data); }",
        "mod api { pub use sha2::Sha256; } fn f() { api::missing::digest(x); }",
    ],
)
def test_no_spurious_calls(scanner: Scanner, tmp_path: Path, source: str) -> None:
    assert not scan(scanner, tmp_path, source)


def test_local_use_and_shadowing(scanner: Scanner, tmp_path: Path) -> None:
    hits = scan(
        scanner,
        tmp_path,
        """
        use sha2::Sha256 as H;
        fn f() {
            { H::digest(x); use sha3::Keccak256 as H; }
            let mut h = H::new();
            { let h = other(); h.update(x); }
            h.update(y);
        }
    """,
    )
    assert [(h.text, h.columns.algorithm) for h in hits] == [
        ("H::digest", "Keccak-256"),
        ("H::new", "SHA-256"),
        ("h.update", "SHA-256"),
    ]


def test_build_and_use_catalog(tmp_path: Path) -> None:
    library = tmp_path / "src"
    library.mkdir()
    (library / "lib.rs").write_text("pub mod bar; pub use bar::f as run;")
    (library / "bar.rs").write_text(
        "pub fn f(data: &[u8]) {} fn private() {} pub(crate) fn internal() {}"
    )
    plugin = load_plugin("rust")
    result = build_catalog(plugin, library, "foo", "1", prefix="foo")
    assert not result.unreadable
    catalog = Catalog()
    path = tmp_path / "foo.json"
    path.write_text(result.catalog)
    catalog.add_symbols_file(path)
    hits = scan(
        Scanner([plugin], {"rust": catalog}),
        tmp_path,
        """
        use foo::bar;
        use foo::bar::f;
        fn sample() { foo::bar::f(x); bar::f(x); f(x); foo::run(x);
                      bar::private(); bar::internal(); }
    """,
    )
    assert [h.text for h in hits] == ["foo::bar::f", "bar::f", "f", "foo::run"]


def test_nested_file_reexport(scanner: Scanner, tmp_path: Path) -> None:
    (tmp_path / "api.rs").write_text(
        "pub mod inner { pub use sha2::Sha256 as Hash; }pub use self::inner::Hash;"
    )
    hits = scan(
        scanner,
        tmp_path,
        """
        mod api;
        use api::Hash;
        mod tests { use super::*; fn example() { Hash::digest(x); } }
    """,
    )
    assert [h.columns.algorithm for h in hits] == ["SHA-256"]


def test_skip_path_override(scanner: Scanner, tmp_path: Path) -> None:
    (tmp_path / "api.rs").write_text("pub use sha2::Sha256 as Hash;")
    (tmp_path / "other.rs").write_text("pub use unrelated::Hash;")
    assert not scan(
        scanner,
        tmp_path,
        '#[path="other.rs"] mod api; fn f() { api::Hash::digest(x); }',
    )


def test_nested_module_symlink(scanner: Scanner, tmp_path: Path) -> None:
    outside = tmp_path / "other"
    (outside / "child").mkdir(parents=True)
    (outside / "child" / "api.rs").write_text("pub use sha2::Sha256 as Hash;")
    symlink(tmp_path / "outer", outside)
    source = """
        mod outer {
            pub mod child {
                mod api;
                pub use self::api::Hash;
            }
        }
        fn example() { outer::child::Hash::digest(x); }
    """
    assert not scan(scanner, tmp_path, source)


@pytest.mark.parametrize("group", ["self, digest", "digest, self"])
def test_module_and_function(scanner: Scanner, tmp_path: Path, group: str) -> None:
    hits = scan(
        scanner,
        tmp_path,
        f"""
        use ring::digest::{{{group}}};
        fn f() {{
            digest(a, data);
            let digest = digest::digest(a, data);
            digest::digest(a, data);
        }}
    """,
    )
    assert [hit.text for hit in hits] == ["digest", "digest::digest", "digest::digest"]


def test_namespaces(scanner: Scanner, tmp_path: Path) -> None:
    hits = scan(
        scanner,
        tmp_path,
        """
        use ring::digest;
        use sha2::Sha256;
        struct Wrapper<T>(T);
        impl<Sha256: Other> Wrapper<Sha256> {
            fn hash(digest: &str) { Sha256::digest(x); digest::digest(a, b); }
        }
    """,
    )
    assert [hit.text for hit in hits] == ["digest::digest"]


def test_pattern_scopes(scanner: Scanner, tmp_path: Path) -> None:
    hits = scan(
        scanner,
        tmp_path,
        """
        use ring::digest::digest;
        fn f() {
            if let Some(digest) = x && b { digest(); }
            match y { Some(s) if digest(a, b) == s => (), _ => () }
            let Some(digest) = x else { digest(a,b); return; };
            digest();
        }
    """,
    )
    assert [hit.location.start_line for hit in hits] == [5, 6]


def test_two_namespaces_share_a_crate_alias(scanner: Scanner, tmp_path: Path) -> None:
    hits = scan(
        scanner,
        tmp_path,
        """
        use ring as r;
        use r::digest::{self, digest};
        fn f() { digest(a, x); digest::digest(a, x); }
    """,
    )
    assert [hit.text for hit in hits] == ["digest", "digest::digest"]


def test_function_does_not_hide_module(scanner: Scanner, tmp_path: Path) -> None:
    hits = scan(
        scanner,
        tmp_path,
        """
        use ring::digest;
        fn digest() {}
        fn f() { digest(); digest::digest(a, x); }
    """,
    )
    assert [hit.text for hit in hits] == ["digest::digest"]


def test_concrete_type_alias(scanner: Scanner, tmp_path: Path) -> None:
    hits = scan(
        scanner,
        tmp_path,
        """
        mod hashes { use sha2::Sha256; pub type Hasher = Sha256; }
        use hashes::Hasher as H;
        fn f() { let mut h = H::new(); h.update(x); h.finalize(); }
    """,
    )
    assert [h.columns.algorithm for h in hits] == ["SHA-256"] * 3


def test_deeply_nested_expressions(scanner: Scanner, tmp_path: Path) -> None:
    source = (
        "fn f(){ " + "wrap(" * 1300 + "sha2::Sha256::digest(x)" + ")" * 1300 + "; }"
    )
    (hit,) = scan(scanner, tmp_path, source)
    assert hit.columns.algorithm == "SHA-256"


@pytest.mark.parametrize("root_name", ["lib.rs", "main.rs"])
@pytest.mark.parametrize("parent_name", ["tasks.rs", "tasks/mod.rs"])
def test_crate_and_parent_paths(
    scanner: Scanner, tmp_path: Path, root_name: str, parent_name: str
) -> None:
    src = tmp_path / "src"
    (src / "tasks").mkdir(parents=True)
    entry = src / root_name
    entry.write_text("mod api; mod tasks; pub use api::Hash;")
    api = src / "api.rs"
    api.write_text(
        "pub use sha2::Sha256 as Hash;"
        "pub use ring::digest::{digest as hash, SHA384 as ALG};"
    )
    tasks = src / parent_name
    tasks.write_text(
        "mod child; use crate::api::{hash, ALG}; use sha2::Digest;\n"
        "pub fn f(x: &[u8]) { hash(&ALG,x); crate::Hash::digest(x); }"
    )
    child = src / "tasks/child.rs"
    child.write_text("use super::{hash, ALG}; fn g(x: &[u8]) { hash(&ALG,x); }")
    with Cache(tmp_path / "cache.db") as cache:
        for digest in ("SHA-384", "SHA-512"):
            api.write_text(api.read_text().replace("SHA384", digest.replace("-", "")))
            result = scanner.scan([src], cache)
            assert not result.unreadable
            assert len(result.findings) == 5
            calls = {
                (h.location.path, h.text): h.columns.algorithm
                for h in result.findings
                if h.syntax is Syntax.CALL
            }
            assert calls == {
                (tasks, "hash"): digest,
                (tasks, "crate::Hash::digest"): "SHA-256",
                (child, "hash"): digest,
            }
        entry.write_text("mod api;")
        assert not scanner.scan([child, tasks], cache).findings


def test_crate_requires_declaration(scanner: Scanner, tmp_path: Path) -> None:
    entry = tmp_path / "lib.rs"
    leaf = tmp_path / "worker.rs"
    leaf.write_text("use crate::H; fn f(){ H::digest(data); }")
    with Cache(tmp_path / "cache.db") as cache:
        assert not scanner.scan([leaf], cache).findings
        for declaration in ("", "mod worker {}", '#[path="other.rs"] mod worker;'):
            entry.write_text("pub use sha2::Sha256 as H;" + declaration)
            assert not scanner.scan([leaf], cache).findings
        entry.write_text("pub use sha2::Sha256 as H; mod worker;")
        (hit,) = scanner.scan([leaf], cache).findings
        assert hit.columns.algorithm == "SHA-256"
        (tmp_path / "main.rs").write_text("pub use sha3::Keccak256 as H; mod worker;")
        assert not scanner.scan([leaf], cache).findings


def test_crate_root_symlink(scanner: Scanner, tmp_path: Path) -> None:
    other = tmp_path / "other.rs"
    other.write_text("pub use sha2::Sha256 as H; mod worker;")
    symlink(tmp_path / "lib.rs", other)
    leaf = tmp_path / "worker.rs"
    leaf.write_text("fn f() { crate::H::digest(x); }")
    assert not scanner.scan([leaf]).findings


def test_absolute_group(scanner: Scanner, tmp_path: Path) -> None:
    hits = scan(
        scanner,
        tmp_path,
        """
        mod ring {}
        use ::{ring::digest::{digest, SHA256}};
        fn f() { digest(&SHA256, b""); }
    """,
    )
    assert [h.text for h in hits] == ["digest", "SHA256"]


@pytest.mark.parametrize(
    "export, expected",
    [
        ("pub use sha3::Keccak256 as H;", ["Keccak-256"]),
        ("pub struct H;", []),
        ("pub struct Other;", ["SHA-256"]),
    ],
)
def test_inner_glob(
    scanner: Scanner, tmp_path: Path, export: str, expected: list[str]
) -> None:
    hits = scan(
        scanner,
        tmp_path,
        f"""
        use sha2::{{Digest, Sha256 as H}};
        mod other {{ {export} }}
        fn f() {{ use other::*; H::digest(b""); }}
    """,
    )
    assert [h.columns.algorithm for h in hits] == expected


def test_inner_function_import_keeps_outer_module(
    scanner: Scanner, tmp_path: Path
) -> None:
    hits = scan(
        scanner,
        tmp_path,
        """
        use ring::digest;
        fn f() {
            use ring::digest::digest;
            digest::digest(&digest::SHA256, b"");
            digest(&digest::SHA384, b"");
        }
    """,
    )
    assert [(h.text, h.columns.algorithm) for h in hits if h.syntax == Syntax.CALL] == [
        ("digest::digest", "SHA-256"),
        ("digest", "SHA-384"),
    ]


def test_ambiguous_globs_do_not_guess(scanner: Scanner, tmp_path: Path) -> None:
    assert not scan(
        scanner,
        tmp_path,
        """
        mod a { pub use sha2::Sha256 as H; }
        mod b { pub use sha3::Keccak256 as H; }
        use a::*;
        use b::*;
        fn f() { H::digest(x); }
    """,
    )


@pytest.mark.parametrize("entry", ["main", "lib"])
def test_nested_module_named_like_root(
    scanner: Scanner, tmp_path: Path, entry: str
) -> None:
    src = tmp_path / "src"
    folder = src / "sub" / entry
    folder.mkdir(parents=True)
    (src / "lib.rs").write_text("mod sub;")
    (src / "sub.rs").write_text(f"mod {entry};")
    (src / "sub/api.rs").write_text("pub use sha3::Keccak256 as H;")
    (folder / "api.rs").write_text("pub use sha2::Sha256 as H;")
    source = src / "sub" / f"{entry}.rs"
    source.write_text("mod api; fn f() { api::H::digest(x); }")
    (hit,) = scanner.scan([source]).findings
    assert hit.columns.algorithm == "SHA-256"


@pytest.mark.parametrize("visibility", ["", "pub "])
def test_import_through_same_named_module(
    scanner: Scanner, tmp_path: Path, visibility: str
) -> None:
    hits = scan(
        scanner,
        tmp_path,
        f"""
        {visibility}use ring::digest;
        {visibility}use digest::{{digest, SHA256}};
        fn f() {{ digest(&SHA256, b""); digest::digest(&SHA256, b""); }}
    """,
    )
    assert [(h.text, h.columns.algorithm) for h in hits if h.syntax is Syntax.CALL] == [
        ("digest", "SHA-256"),
        ("digest::digest", "SHA-256"),
    ]
