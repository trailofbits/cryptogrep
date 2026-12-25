from pathlib import Path

from cryptogrep.scanner import create_scanner


def calls(tmp_path: Path, source: str) -> list[tuple[str, str]]:
    path = tmp_path / "lib.rs"
    path.write_text(source, encoding="utf-8")
    result = create_scanner(["rust"]).scan([path])
    assert not result.unreadable
    return [(hit.text, hit.columns.algorithm) for hit in result.findings]


def test_typed_receivers(tmp_path: Path) -> None:
    assert calls(
        tmp_path,
        """
        use sha2::{Digest, Sha256 as Hash};
        fn feed(h: &mut Hash, ctx: &mut ring::digest::Context) {
            h.update(b"");
            ctx.update(b"");
            let mut k: sha3::Keccak256 = Default::default();
            k.update(b"");
            k.finalize();
        }
        fn other<Hash: Digest>(h: &mut Hash) { h.update(b""); }
        """,
    ) == [
        ("h.update", "SHA-256"),
        ("ctx.update", ""),
        ("k.update", "Keccak-256"),
        ("k.finalize", "Keccak-256"),
    ]


def test_annotated_constructor_keeps_algorithm(tmp_path: Path) -> None:
    assert calls(
        tmp_path,
        """
        use ring::digest::{Context, SHA384};
        fn hash() {
            let ctx: Context = Context::new(&SHA384);
            ctx.finish();
        }
        """,
    ) == [("Context::new", "SHA-384"), ("SHA384", "SHA-384"), ("ctx.finish", "SHA-384")]


def test_inner_use_shadows_outer_value_for_block_only(tmp_path: Path) -> None:
    assert calls(
        tmp_path,
        """
        fn hash(digest: fn()) {
            digest();
            {
                digest(&SHA256, b"");
                use ring::digest::{digest, SHA256};
                let digest = || {};
                digest();
            }
            digest();
        }
        """,
    ) == [("digest", "SHA-256"), ("SHA256", "SHA-256")]


def test_inner_import_can_be_shadowed_again(tmp_path: Path) -> None:
    assert calls(
        tmp_path,
        """
        mod other { pub fn digest() {} }
        fn hash(digest: fn()) {
            use ring::digest::{digest, SHA256};
            { use other::digest; digest(); }
            digest(&SHA256, b"");
        }
        """,
    ) == [("digest", "SHA-256"), ("SHA256", "SHA-256")]


def test_trait_signatures_are_not_uses(tmp_path: Path) -> None:
    assert calls(
        tmp_path,
        """
        use ring::digest::{digest, SHA256};
        pub trait Hasher {
            fn digest(&self, data: &[u8]) -> Vec<u8>;
            fn verify(&self, digest: &[u8]) -> bool;
            fn fallback(&self, data: &[u8]) {
                let _ = digest(&SHA256, data);
            }
        }
        """,
    ) == [("digest", "SHA-256"), ("SHA256", "SHA-256")]


def digest_calls(tmp_path: Path, body: str) -> list[str]:
    source = (
        "use ring::digest::{digest, SHA256, SHA384};"
        "fn example(b: bool) { let mut alg = &SHA256; " + body + " }"
    )
    return [alg for text, alg in calls(tmp_path, source) if text == "digest"]


def test_maybe_changed_arguments(tmp_path: Path) -> None:
    for change in (
        "let _ = b && { alg = &SHA384; true };",
        "let _ = b || { alg = &SHA384; true };",
        "choose(&mut alg);",
        "let mut set = || { alg = &SHA384; }; set();",
        "let _ = async { alg = &SHA384; };",
    ):
        result = digest_calls(
            tmp_path,
            'let saved = alg; digest(alg, b""); '
            + change
            + 'digest(alg, b""); digest(saved, b"");',
        )
        assert result == ["SHA-256", "", "SHA-256"], change


def test_loop_carried_arguments(tmp_path: Path) -> None:
    assert digest_calls(
        tmp_path,
        """
        let saved = alg;
        for _ in 0..2 {
            digest(alg, b"");
            digest(saved, b"");
            alg = &SHA384;
            digest(alg, b"");
        }
        """,
    ) == ["", "SHA-256", "SHA-384"]


def test_conditional_exit_and_dead_code(tmp_path: Path) -> None:
    assert digest_calls(
        tmp_path,
        """
        if b {
            alg = &SHA384;
            return;
            digest(alg, b"");
        }
        digest(alg, b"");
        """,
    ) == ["SHA-384", "SHA-256"]


def test_match_keeps_the_common_receiver_type(tmp_path: Path) -> None:
    result = calls(
        tmp_path,
        """
        use ring::digest::{Context, SHA256, SHA384, SHA512};
        fn hash(bits: usize, msg: &[u8]) {
            let mut h = match bits {
                256 => Context::new(&SHA256),
                384 => Context::new(&SHA384),
                512 => Context::new(&SHA512),
                _ => return,
            };
            h.update(msg);
            let _ = h.finish();
        }
        """,
    )
    assert result[-2:] == [("h.update", ""), ("h.finish", "")]


def test_match_keeps_only_values_that_reach_the_call(tmp_path: Path) -> None:
    assert digest_calls(
        tmp_path,
        """
        let chosen = match b {
            true => alg,
            false => return,
        };
        digest(chosen, b"");
        """,
    ) == ["SHA-256"]


def test_calls_in_places_and_parentheses(tmp_path: Path) -> None:
    assert digest_calls(
        tmp_path,
        """
        let mut out = [0u8; 256];
        out[digest(alg, b"").as_ref()[0] as usize] = 5;
        (digest)(&SHA384, b"");
        """,
    ) == ["SHA-256", "SHA-384"]
