#!/bin/sh
# Builds src/cryptogrep/catalogs/javascript/jose.json from jose's
# declarations (dist/types).
# Run from the repository root: sh scripts/catalogs/javascript-jose.sh
# Set SRC to a directory holding jose-6.3.1.tgz to use it instead of
# downloading it.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
. scripts/catalogs/common.sh
npm_package jose 6.3.1 'sha512-mk93iX+xGxYGLrE4ClUZQ7ejfBIr6BO8ZZJ0/sFHlMAA1lJJRkVTN1eOOf+OWHvX6d0yEAixxyPOE7P6oZhOEg==' jose
# The package root, so that package.json maps dist/types to modules. The
# header and option fields that name algorithms, curves and key sizes.
uv run cryptogrep build -l javascript -n jose --library-version 6.3.1 \
    --exclude 'dist/webapi/' \
    --field 'jose.*HeaderParameters.alg' \
    --field 'jose.*HeaderParameters.enc' \
    --field 'jose.*Options.algorithms' \
    --field 'jose.*Options.keyManagementAlgorithms' \
    --field 'jose.*Options.contentEncryptionAlgorithms' \
    --field 'jose*.GenerateKeyPairOptions.*' \
    --field 'jose*.GenerateSecretOptions.*' \
    "$src/jose" > "$tmp/jose.json"
mv "$tmp/jose.json" src/cryptogrep/catalogs/javascript/jose.json
