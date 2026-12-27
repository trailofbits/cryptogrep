use sha2::{Digest, Sha256 as H, Sha512};
use sha3::{Keccak256, Sha3_256};

fn hashes(data: &[u8]) {
    let _ = sha2::Sha256::digest(data); // expect: SHA-256 | hash | hash |
    let _ = H::digest(data); // expect: SHA-256 | hash | hash |
    let _ = Sha512::digest(data); // expect: SHA-512 | hash | hash |
    let _ = Keccak256::digest(data); // expect: Keccak-256 | hash | hash |
    let _ = Sha3_256::digest(data); // expect: SHA3-256 | hash | hash |
    let mut hasher = H::new(); // expect: SHA-256 | hash | hash |
    hasher.update(data); // expect: SHA-256 | hash | hash |
    let _ = hasher.finalize(); // expect: SHA-256 | hash | hash |
    let _ = "H::digest(data)";
    // H::digest(data);
}

fn default_hashers(data: &[u8]) {
    let mut h = H::default(); // expect: SHA-256 | hash | hash |
    h.update(data); // expect: SHA-256 | hash | hash |
    let _ = h.finalize(); // expect: SHA-256 | hash | hash |
    let _ = sha3::Keccak256::default().chain_update(data).finalize(); // expect: Keccak-256 | hash | hash |, Keccak-256 | hash | hash |, Keccak-256 | hash | hash |
}

fn finalize_into(mut hasher: H) {
    let mut out = sha2::digest::Output::<H>::default();
    hasher.finalize_into_reset(&mut out); // expect: SHA-256 | hash | hash |
    hasher.finalize_into(&mut out); // expect: SHA-256 | hash | hash |
}

fn finalize_fixed(mut hasher: Keccak256) {
    use sha3::digest::{FixedOutput, FixedOutputReset};
    let _ = hasher.finalize_fixed_reset(); // expect: Keccak-256 | hash | hash |
    let _ = hasher.finalize_fixed(); // expect: Keccak-256 | hash | hash |
}
