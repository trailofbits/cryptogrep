#!/bin/sh
# Builds src/cryptogrep/catalogs/swift/cryptoextras.json from swift-crypto
# 5.2.0's CryptoExtras module (imported as CryptoExtras or _CryptoExtras).
# Run from the repository root on macOS, where CryptoExtras extends
# CryptoKit's types: sh scripts/catalogs/swift-cryptoextras.sh
# Set SRC to a directory with 'swift-crypto' and 'swift-asn1' checkouts at
# the tags below to use them instead of cloning them.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
. scripts/catalogs/common.sh
checkout https://github.com/apple/swift-crypto 5.2.0 swift-crypto
# swift-crypto asks for swift-asn1 from 1.2.0 on; this is the newest release.
checkout https://github.com/apple/swift-asn1 1.7.6 swift-asn1
# The build uses the swift-asn1 checkout next to swift-crypto.
(cd "$src/swift-crypto" && SWIFTCI_USE_LOCAL_DEPS=1 swift build \
    --scratch-path "$tmp/build" --target CryptoExtras)
mac=$(xcrun --show-sdk-path --sdk macosx)
macv=$(xcrun --show-sdk-version --sdk macosx)
mkdir "$tmp/graphs"
# Internal symbols are extracted too, since that also keeps public names
# that start with an underscore (AES._CBC); build reads the public ones.
xcrun swift-symbolgraph-extract -module-name CryptoExtras \
    -I "$tmp/build/debug" -I "$src/swift-crypto/Sources/CCryptoBoringSSL/include" \
    -sdk "$mac" -target "arm64-apple-macos$macv" \
    -minimum-access-level internal -output-dir "$tmp/graphs"
uv run cryptogrep build -l swift -n CryptoExtras --library-version 5.2.0 \
    --field 'CryptoExtras.*' "$tmp/graphs" > "$tmp/cryptoextras-built.json"
printf 'CryptoExtras\n_CryptoExtras\n' | uv run scripts/catalogs/edit.py paths \
    "$tmp/cryptoextras-built.json" CryptoExtras - > "$tmp/cryptoextras.json"
mv "$tmp/cryptoextras.json" src/cryptogrep/catalogs/swift/cryptoextras.json
