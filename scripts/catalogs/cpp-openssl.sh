#!/bin/sh
# Builds src/cryptogrep/catalogs/cpp/openssl.json from OpenSSL's public
# headers. Run from the repository root: sh scripts/catalogs/cpp-openssl.sh
# Needs git, perl, make and a C compiler. Set SRC to a directory holding an
# 'openssl' checkout at the tag to use it instead of cloning.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
. scripts/catalogs/common.sh
TAG=openssl-3.6.5
checkout https://github.com/openssl/openssl.git "$TAG" openssl
lib=$src/openssl
if [ -n "${SRC:-}" ]; then
    # The next steps write into the checkout: build from a copy of SRC's.
    git clone -q --no-checkout "$lib" "$tmp/openssl"
    git -C "$tmp/openssl" checkout -q "$(git -C "$lib" rev-parse HEAD)"
    lib=$tmp/openssl
fi
# Generate the headers that are templates (*.h.in), as 'make install' would.
(cd "$lib" && perl Configure >/dev/null && make build_generated >/dev/null)
# Enable every optional feature, so that no declaration is left out, except
# KTLS, which needs Linux headers.
perl -0pi -e 's/^# *ifndef (OPENSSL_NO_(?!KTLS\b)\w+)\n# *define \1\n# *endif\n//mg' \
    "$lib/include/openssl/configuration.h"
# Empty system headers: declarations no longer depend on the build platform.
stubs=$tmp/stubs
grep -ho '^ *# *include *<[^>]*>' "$lib"/include/openssl/*.h | sed 's/.*<\(.*\)>/\1/' |
    grep -v '^openssl/' | sort -u | while read -r header; do
        mkdir -p "$stubs/$(dirname "$header")"
        : >"$stubs/$header"
    done
echo '#define INT_MAX 2147483647' >"$stubs/limits.h"
# Inside the checkout, so that build records its commit. Every deprecated
# declaration is kept: older code still calls them.
stage=$lib/.cryptogrep/include
uv run python scripts/catalogs/flatten_headers.py "$lib/include" openssl "$stubs" "$stage" \
    -- -std=c11 -DOPENSSL_API_COMPAT=0x00908000L
uv run cryptogrep build -l cpp -n OpenSSL --library-version 3.6.5 --grammar c \
    "$stage" >src/cryptogrep/catalogs/cpp/openssl.json
