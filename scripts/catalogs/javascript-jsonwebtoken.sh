#!/bin/sh
# Builds src/cryptogrep/catalogs/javascript/jsonwebtoken.json from the
# typings of jsonwebtoken (@types/jsonwebtoken 9.0.10, for jsonwebtoken
# 9.0.3). The Node.js catalog must be built first: the typings use its
# KeyObject.
# Run from the repository root: sh scripts/catalogs/javascript-jsonwebtoken.sh
# Set SRC to a directory holding jsonwebtoken-9.0.10.tgz to use it instead of
# downloading it.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
. scripts/catalogs/common.sh
npm_package @types/jsonwebtoken 9.0.10 'sha512-asx5hIG9Qmf/1oStypjanR7iKTv0gXQ1Ov/jfrX6kS/EO0OFni8orbmGCn0672NHR3kXHwpAwR+B368ZGN/2rA==' jsonwebtoken
# The algorithm options, and a token header's algorithm.
uv run cryptogrep build -l javascript -n jsonwebtoken --library-version 9.0.10 \
    --field 'jsonwebtoken.SignOptions.algorithm' \
    --field 'jsonwebtoken.VerifyOptions.algorithms' \
    --field 'jsonwebtoken.JwtHeader.alg' \
    "$src/jsonwebtoken" > "$tmp/jsonwebtoken.json"
mv "$tmp/jsonwebtoken.json" src/cryptogrep/catalogs/javascript/jsonwebtoken.json
