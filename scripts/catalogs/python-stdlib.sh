#!/bin/sh
# Builds the Python standard library catalogs (hashlib, hmac, secrets, ssl)
# in src/cryptogrep/catalogs/python/ from typeshed's stubs.
# Run from the repository root: sh scripts/catalogs/python-stdlib.sh
# Set SRC to a directory holding a 'typeshed' checkout at the commit below
# to use it instead of fetching it.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
. scripts/catalogs/common.sh
TYPESHED=31b7fdb7031b86c3889e0f99f3218aa563eadd3e
# The newest Python version the stubs at that commit describe.
PY=3.15
checkout_commit https://github.com/python/typeshed "$TYPESHED" typeshed
stdlib=$src/typeshed/stdlib
out=$tmp/out
mkdir "$out"
# Each library's root holds its stub and the private modules it re-exports
# from; types from other modules come from --types-from. The roots are
# inside the checkout, so that build records its commit.
lib=$src/typeshed/.cryptogrep
rm -rf "$lib"
mkdir -p "$lib/hashlib" "$lib/hmac" "$lib/secrets" "$lib/ssl" "$lib/types"
cp "$stdlib/hashlib.pyi" "$stdlib/_hashlib.pyi" "$stdlib/_blake2.pyi" "$lib/hashlib/"
cp "$stdlib/hmac.pyi" "$stdlib/_hashlib.pyi" "$lib/hmac/"
cp "$stdlib/secrets.pyi" "$lib/secrets/"
cp "$stdlib/ssl.pyi" "$stdlib/_ssl.pyi" "$lib/ssl/"
# secrets re-exports hmac.compare_digest and random.SystemRandom.
cp "$stdlib/hmac.pyi" "$stdlib/_hashlib.pyi" "$stdlib/random.pyi" "$stdlib/_random.pyi" "$lib/types/"
uv run cryptogrep build -l python -n hashlib --library-version "$PY" "$lib/hashlib" > "$out/hashlib.json"
uv run cryptogrep build -l python -n hmac --library-version "$PY" "$lib/hmac" > "$out/hmac.json"
uv run cryptogrep build -l python -n secrets --library-version "$PY" \
    --types-from "$lib/types" "$lib/secrets" > "$out/secrets.json"
uv run cryptogrep build -l python -n ssl --library-version "$PY" \
    --private 'ssl._create_unverified_context' \
    --private 'ssl._create_default_https_context' \
    --field 'ssl.SSLContext.verify_mode' \
    --field 'ssl.SSLContext.check_hostname' \
    --field 'ssl.SSLContext.minimum_version' \
    --field 'ssl.SSLContext.maximum_version' \
    --field 'ssl.SSLContext.options' \
    --field 'ssl.SSLContext.verify_flags' \
    --field 'ssl.SSLContext.hostname_checks_common_name' \
    --field 'ssl.SSLContext.post_handshake_auth' \
    --field 'ssl.SSLContext.keylog_filename' \
    "$lib/ssl" > "$out/ssl.json"
rm -rf "$lib"
mv "$out"/*.json src/cryptogrep/catalogs/python/
