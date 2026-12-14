#!/bin/sh
# Builds src/cryptogrep/catalogs/python/cryptography.json from pyca/cryptography.
# Run from the repository root: sh scripts/catalogs/python-cryptography.sh
# Set SRC to a directory with a 'cryptography' checkout at the tag below to
# use it instead of cloning it.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
. scripts/catalogs/common.sh
checkout https://github.com/pyca/cryptography 51.0.1 cryptography
# The bases of cryptography's types outside the package are abc, typing,
# enum and built-in classes, which add nothing to list. The signature and
# public key algorithm OIDs name algorithms; the other OIDs do not.
uv run cryptogrep build -l python -n cryptography --library-version 51.0.1 \
    --field 'cryptography.x509.SignatureAlgorithmOID.*' \
    --field 'cryptography.x509.PublicKeyAlgorithmOID.*' \
    "$src/cryptography/src" > "$tmp/cryptography.json"
mv "$tmp/cryptography.json" src/cryptogrep/catalogs/python/cryptography.json
