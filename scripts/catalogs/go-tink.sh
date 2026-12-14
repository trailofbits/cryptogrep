#!/bin/sh
# Builds src/cryptogrep/catalogs/go/tink.json from tink-go and its KMS
# integrations. Run from the repository root: sh scripts/catalogs/go-tink.sh
# Set SRC to a directory with checkouts of tink-go, tink-go-awskms,
# tink-go-gcpkms and tink-go-hcvault at the tags below, and GO_SRC as for
# go-crypto.sh, to use them instead of downloading them.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
. scripts/catalogs/common.sh
go_types
checkout https://github.com/tink-crypto/tink-go v2.9.0 tink-go
checkout https://github.com/tink-crypto/tink-go-awskms v3.0.0 tink-go-awskms
checkout https://github.com/tink-crypto/tink-go-gcpkms v2.4.0 tink-go-gcpkms
checkout https://github.com/tink-crypto/tink-go-hcvault v2.5.0 tink-go-hcvault
# Test support and generated protobuf packages are not part of the API.
uv run cryptogrep build -l go -n Tink --library-version v2.9.0 \
    --library-prefix github.com/tink-crypto/tink-go/v2/ \
    --exclude testutil/ --exclude testkeyset/ --exclude testing/ --exclude proto/ \
    --types-from "$types" \
    "$src/tink-go" > "$tmp/tink-go.json"
uv run cryptogrep build -l go -n Tink --library-version v3.0.0 \
    --library-prefix github.com/tink-crypto/tink-go-awskms/v3/ \
    --types-from "$types" \
    "$src/tink-go-awskms/v3" > "$tmp/awskms.json"
uv run cryptogrep build -l go -n Tink --library-version v2.4.0 \
    --library-prefix github.com/tink-crypto/tink-go-gcpkms/v2/ \
    --types-from "$types" \
    "$src/tink-go-gcpkms" > "$tmp/gcpkms.json"
uv run cryptogrep build -l go -n Tink --library-version v2.5.0 \
    --library-prefix github.com/tink-crypto/tink-go-hcvault/v2/ \
    --types-from "$types" \
    "$src/tink-go-hcvault" > "$tmp/hcvault.json"
uv run scripts/catalogs/merge.py Tink "$tmp/tink-go.json" "$tmp/awskms.json" \
    "$tmp/gcpkms.json" "$tmp/hcvault.json" > "$tmp/tink.json"
mv "$tmp/tink.json" src/cryptogrep/catalogs/go/tink.json
