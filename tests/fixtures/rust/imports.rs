use ring::digest::{self, Context, SHA256, digest as hash};

mod api {
    pub use ring::digest::{SHA384 as ALG, digest as compute};
}

fn hashes(data: &[u8]) {
    let _ = ring::digest::digest(&SHA256, data); // expect: SHA-256 | hash | hash |, SHA-256 | hash | |
    let _ = digest::digest(&SHA256, data); // expect: SHA-256 | hash | hash |, SHA-256 | hash | |
    let _ = hash(&SHA256, data); // expect: SHA-256 | hash | hash |, SHA-256 | hash | |
    let _ = api::compute(&api::ALG, data); // expect: SHA-384 | hash | hash |, SHA-384 | hash | |
    let mut ctx = Context::new(&digest::SHA512); // expect: SHA-512 | hash | hash |, SHA-512 | hash | |
    ctx.update(data); // expect: SHA-512 | hash | hash |
    let _ = ctx.finish(); // expect: SHA-512 | hash | hash |
}
