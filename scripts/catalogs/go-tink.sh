#!/bin/sh
# Builds src/cryptogrep/catalogs/go/tink.json from tink-go and its KMS
# integrations. Run from the repository root: sh scripts/catalogs/go-tink.sh
# Set TINK_SRC to a directory with checkouts of tink-go, tink-go-awskms,
# tink-go-gcpkms and tink-go-hcvault at the tags below, and GO_SRC to the
# 'src' directory of an unpacked go1.27.5 source release, to use them instead
# of downloading them.
set -eu
GO=go1.27.5
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
if [ -n "${GO_SRC:-}" ]; then
    gosrc=$GO_SRC
else
    curl -sSfL "https://go.dev/dl/$GO.src.tar.gz" | tar -xz -C "$tmp" go/VERSION go/src
    gosrc=$tmp/go/src
fi
if [ "$(head -n 1 "$gosrc/../VERSION")" != "$GO" ]; then
    echo "'$gosrc' is not the source of $GO" >&2
    exit 1
fi
src=${TINK_SRC:-$tmp}
checkout() {
    if [ -z "${TINK_SRC:-}" ]; then
        git clone -q --depth 1 --branch "$2" "https://github.com/tink-crypto/$1" "$src/$1"
    fi
    if [ "$(git -C "$src/$1" describe --tags --exact-match)" != "$2" ]; then
        echo "'$src/$1' is not at $2" >&2
        exit 1
    fi
}
checkout tink-go v2.9.0
checkout tink-go-awskms v3.0.0
checkout tink-go-gcpkms v2.4.0
checkout tink-go-hcvault v2.5.0
# Test support and generated protobuf packages are not part of the API.
uv run cryptogrep build -l go -n Tink --library-version v2.9.0 \
    --library-prefix github.com/tink-crypto/tink-go/v2/ \
    --exclude testutil/ --exclude testkeyset/ --exclude testing/ --exclude proto/ \
    --types-from "$gosrc" \
    "$src/tink-go" > "$tmp/tink-go.json"
uv run cryptogrep build -l go -n Tink --library-version v3.0.0 \
    --library-prefix github.com/tink-crypto/tink-go-awskms/v3/ \
    --types-from "$gosrc" \
    "$src/tink-go-awskms/v3" > "$tmp/awskms.json"
uv run cryptogrep build -l go -n Tink --library-version v2.4.0 \
    --library-prefix github.com/tink-crypto/tink-go-gcpkms/v2/ \
    --types-from "$gosrc" \
    "$src/tink-go-gcpkms" > "$tmp/gcpkms.json"
uv run cryptogrep build -l go -n Tink --library-version v2.5.0 \
    --library-prefix github.com/tink-crypto/tink-go-hcvault/v2/ \
    --types-from "$gosrc" \
    "$src/tink-go-hcvault" > "$tmp/hcvault.json"
# The four catalogs have disjoint modules.
uv run python -c '
import json, sys
modules = {}
for path in sys.argv[1:]:
    for module, entry in json.load(open(path))["modules"].items():
        assert module not in modules, module
        modules[module] = entry
catalog = {"library": "Tink", "version": 3, "modules": dict(sorted(modules.items()))}
print(json.dumps(catalog, indent=4, ensure_ascii=False))
' "$tmp/tink-go.json" "$tmp/awskms.json" "$tmp/gcpkms.json" "$tmp/hcvault.json" \
    > src/cryptogrep/catalogs/go/tink.json
