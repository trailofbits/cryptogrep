#!/bin/sh
# Builds src/cryptogrep/catalogs/swift/cryptoextras.json from swift-crypto
# 5.2.0's CryptoExtras module (imported as CryptoExtras or _CryptoExtras).
# Run from the repository root on macOS, where CryptoExtras extends
# CryptoKit's types: sh scripts/catalogs/swift-cryptoextras.sh
# Set SRC to a directory with 'swift-crypto' and 'swift-asn1' checkouts at
# the commits below to use them instead of fetching them.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
. scripts/catalogs/common.sh
# swift-crypto 5.2.0.
checkout_commit https://github.com/apple/swift-crypto \
    b0b1963823fe828065ef49c09c8c9489f43cf7be swift-crypto
# swift-crypto asks for swift-asn1 from 1.2.0 on; this is 1.7.6, the newest
# release.
checkout_commit https://github.com/apple/swift-asn1 \
    811e7af3a1829600a9bc34e03ff70d2e849c28c7 swift-asn1
# The build uses the swift-asn1 checkout next to swift-crypto.
(cd "$src/swift-crypto" && SWIFTCI_USE_LOCAL_DEPS=1 swift build \
    --scratch-path "$tmp/build" --target CryptoExtras)
mac=$(xcrun --show-sdk-path --sdk macosx)
macv=$(xcrun --show-sdk-version --sdk macosx)
# The graphs are inside the checkout, so that build records its commit.
graphs=$src/swift-crypto/.cryptogrep
rm -rf "$graphs"
mkdir "$graphs"
# Internal symbols are extracted too, since that also keeps public names
# that start with an underscore (AES._CBC); build reads the public ones.
xcrun swift-symbolgraph-extract -module-name CryptoExtras \
    -I "$tmp/build/debug" -I "$src/swift-crypto/Sources/CCryptoBoringSSL/include" \
    -sdk "$mac" -target "arm64-apple-macos$macv" \
    -minimum-access-level internal -output-dir "$graphs"
uv run cryptogrep build -l swift -n CryptoExtras --library-version 5.2.0 \
    --field 'CryptoExtras.*' "$graphs" > "$tmp/cryptoextras-built.json"
printf 'CryptoExtras\n_CryptoExtras\n' | uv run scripts/catalogs/edit.py paths \
    "$tmp/cryptoextras-built.json" CryptoExtras - > "$tmp/cryptoextras.json"
mv "$tmp/cryptoextras.json" src/cryptogrep/catalogs/swift/cryptoextras.json
