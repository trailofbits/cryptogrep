#!/bin/sh
# Run from the repository root: sh scripts/catalogs/rust-hashes.sh
# Set SRC to a Cargo registry cache directory containing the four .crate
# archives to use them instead of downloading them.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

crate() {
    archive=$1-$2.crate
    if [ -n "${SRC:-}" ]; then
        cp "$SRC/$archive" "$tmp/$archive"
    else
        curl -sSfL "https://static.crates.io/crates/$1/$archive" -o "$tmp/$archive"
    fi
    echo "$3  $tmp/$archive" | shasum -a 256 -c - >&2
    mkdir "$tmp/$1"
    tar -xzf "$tmp/$archive" -C "$tmp/$1" --strip-components 1
}

crate sha2 0.10.9 a7507d819769d01a365ab707794a4084392c824f54a7a6a7862f8c3d0892b283
crate sha3 0.10.9 77fd7028345d415a4034cf8777cd4f8ab1851274233b45f84e3d955502d93874
crate digest 0.10.7 9ed9a281f7bc9b7576e61468ba615a66a5c8cfdff42420a70aa82701a3b1e292
crate ring 0.17.14 a4689e6c2294d81e88dc6261c768b63bc4fcdb852be6d1352498b114f61383b7
uv run --frozen scripts/catalogs/rust_hashes.py "$tmp"
mv "$tmp/sha2.json" "$tmp/sha3.json" "$tmp/ring.json" src/cryptogrep/catalogs/rust/
