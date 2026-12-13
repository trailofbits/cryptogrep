#!/bin/sh
# Builds src/cryptogrep/catalogs/swift/{cryptokit,security,commoncrypto}.json
# from the symbol graphs of the iOS and macOS SDKs of the selected Xcode
# (xcode-select). Each module's version names the SDKs; another Xcode gives
# the API of its SDKs, and the diff shows what changed.
# Run from the repository root on macOS: sh scripts/catalogs/swift-apple.sh
#
# Without Xcode, CryptoKit's names (except SecureEnclave's) can be had from
# swift-crypto's Crypto module, which declares the same API (see
# swift-cryptoextras.sh for building its symbol graphs). Security's and
# CommonCrypto's Swift names cannot: Apple's open-source headers have the C
# names only, and the Swift importer renames many Security names.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
ios=$(xcrun --show-sdk-path --sdk iphoneos)
mac=$(xcrun --show-sdk-path --sdk macosx)
iosv=$(xcrun --show-sdk-version --sdk iphoneos)
macv=$(xcrun --show-sdk-version --sdk macosx)
version="iOS $iosv SDK, macOS $macv SDK"
for m in CryptoKit Security CommonCrypto; do
    mkdir -p "$tmp/graphs/$m/ios" "$tmp/graphs/$m/macos"
    xcrun swift-symbolgraph-extract -module-name $m -sdk "$ios" \
        -target "arm64-apple-ios$iosv" -minimum-access-level public \
        -output-dir "$tmp/graphs/$m/ios"
    xcrun swift-symbolgraph-extract -module-name $m -sdk "$mac" \
        -target "arm64-apple-macos$macv" -minimum-access-level public \
        -output-dir "$tmp/graphs/$m/macos"
done
uv run cryptogrep build -l swift -n CryptoKit --library-version "$version" \
    --field 'CryptoKit.*' "$tmp/graphs/CryptoKit" > "$tmp/cryptokit-built.json"
uv run cryptogrep build -l swift -n CommonCrypto --library-version "$version" \
    "$tmp/graphs/CommonCrypto" > "$tmp/commoncrypto-built.json"
uv run cryptogrep build -l swift -n Security --library-version "$version" \
    "$tmp/graphs/Security" > "$tmp/security-all.json"
# Security on macOS also has the CDSA APIs (with their OID tables, X.509
# templates and GUIDs), code signing, authorization and sessions, and ASN.1
# templates, which are not cryptographic uses; error codes are not uses
# either.
uv run scripts/catalogs/edit.py drop "$tmp/security-all.json" \
    'Security.CSSM*' 'Security.cssm*' 'Security.kCSSM*' 'Security.MDS*' \
    'Security.oid*' 'Security.OID_*' 'Security.APPLE_*' 'Security.INTEL_*' \
    'Security.NETSCAPE_*' 'Security.CE_*' 'Security.DT_*' 'Security.GNT_*' \
    'Security.gGuid*' 'Security.SECURITY_TYPE_UNIFICATION' 'Security.SEC_OS_*' \
    'Security.SecCode*' 'Security.SecStaticCode*' 'Security.SecRequirement*' \
    'Security.SecCS*' 'Security.kSecCS*' 'Security.kSecCode*' \
    'Security.SecGuest*' 'Security.kSecGuest*' 'Security.kSecCFError*' \
    'Security.SecTask*' 'Security.Authorization*' 'Security.kAuthorization*' \
    'Security.Session*' 'Security.SecAsn1*' 'Security.kSecAsn1*' \
    'Security.SEC_ASN1*' 'Security.BER_*' 'Security.errSec*' 'Security.errSSL*' \
    'Security.errAuthorization*' 'Security.errSession*' \
    > "$tmp/security-built.json"
# Swift code sees Security through every SDK module that imports it, and
# CommonCrypto only through its own module.
sh scripts/catalogs/apple_modules.sh Security SecRandomCopyBytes > "$tmp/security-paths.txt"
uv run scripts/catalogs/edit.py paths "$tmp/security-built.json" Security \
    "$tmp/security-paths.txt" > "$tmp/security.json"
sh scripts/catalogs/apple_modules.sh CommonCrypto CC_SHA256 > "$tmp/commoncrypto-paths.txt"
uv run scripts/catalogs/edit.py paths "$tmp/commoncrypto-built.json" CommonCrypto \
    "$tmp/commoncrypto-paths.txt" > "$tmp/commoncrypto.json"
# swift-crypto's Crypto module is CryptoKit's API.
printf 'Crypto\nCryptoKit\n' | uv run scripts/catalogs/edit.py paths \
    "$tmp/cryptokit-built.json" CryptoKit - > "$tmp/cryptokit.json"
for name in cryptokit security commoncrypto; do
    mv "$tmp/$name.json" "src/cryptogrep/catalogs/swift/$name.json"
done
