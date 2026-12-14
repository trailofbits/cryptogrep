#!/bin/sh
# Builds src/cryptogrep/catalogs/python/bcrypt.json from pyca/bcrypt.
# Run from the repository root: sh scripts/catalogs/python-bcrypt.sh
# Set SRC to a directory with a 'bcrypt' checkout at the tag below to use it
# instead of cloning it.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
. scripts/catalogs/common.sh
checkout https://github.com/pyca/bcrypt 5.1.0 bcrypt
uv run cryptogrep build -l python -n bcrypt --library-version 5.1.0 \
    "$src/bcrypt/src" > "$tmp/bcrypt.json"
mv "$tmp/bcrypt.json" src/cryptogrep/catalogs/python/bcrypt.json
