#!/bin/sh
# Builds src/cryptogrep/catalogs/swift/{cryptokit,security,commoncrypto}.json,
# the C catalogs src/cryptogrep/catalogs/cpp/{security,commoncrypto}.json and
# the table of their C names, scripts/catalogs/apple-c-names.tsv, from the
# symbol graphs of the iOS and macOS SDKs of the selected Xcode
# (xcode-select). Each module's version names the SDKs; another Xcode gives
# the API of its SDKs, and the diff shows what changed.
# Run from the repository root on macOS with Xcode, which the build needs
# (xcrun and the SDKs): sh scripts/catalogs/swift-apple.sh
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
ios=$(xcrun --show-sdk-path --sdk iphoneos)
mac=$(xcrun --show-sdk-path --sdk macosx)
iosv=$(xcrun --show-sdk-version --sdk iphoneos)
macv=$(xcrun --show-sdk-version --sdk macosx)
iosb=$(xcrun --show-sdk-build-version --sdk iphoneos)
macb=$(xcrun --show-sdk-build-version --sdk macosx)
version="iOS $iosv SDK ($iosb), macOS $macv SDK ($macb)"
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
# Security on macOS also has the CDSA APIs (deprecated since macOS 10.7,
# with their OID tables, X.509 templates and GUIDs), code signing,
# authorization and sessions, and ASN.1 templates, which are left out;
# error codes are not uses.
uv run scripts/catalogs/edit.py drop "$tmp/security-all.json" \
    'Security.CSSM*' 'Security.cssm*' 'Security.kCSSM*' 'Security.MDS*' \
    'Security.oid*' 'Security.OID_*' 'Security.APPLE_*' 'Security.INTEL_*' \
    'Security.NETSCAPE_*' 'Security.CE_*' 'Security.DT_*' 'Security.GNT_*' \
    'Security.gGuid*' 'Security.SECURITY_TYPE_UNIFICATION' 'Security.SEC_OS_*' \
    'Security.SecCode*' 'Security.SecStaticCode*' 'Security.SecRequirement*' \
    'Security.SecCS*' 'Security.kSecCS*' 'Security.kSecCode*' \
    'Security.kSecGuest*' 'Security.kSecCFError*' \
    'Security.SecTask*' 'Security.Authorization*' 'Security.kAuthorization*' \
    'Security.Session*' 'Security.SecAsn1*' \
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
# The C names of the Swift names, and the C catalogs for C and
# Objective-C: one module per framework, visible through its headers and
# the umbrella headers of the frameworks that make it visible to Swift.
uv run scripts/catalogs/apple_c.py names "$tmp/graphs" "$tmp/security.json" \
    "$tmp/commoncrypto.json" > "$tmp/apple-c-names.tsv"
for sdk in "$ios" "$mac"; do
    for header in "$sdk"/System/Library/Frameworks/Security.framework/Headers/*.h; do
        echo "Security/${header##*/}"
    done
    for header in "$sdk"/usr/include/CommonCrypto/*.h; do
        echo "CommonCrypto/${header##*/}"
    done
done > "$tmp/headers.txt"
for name in security commoncrypto; do
    case $name in
        security) module=Security ;;
        *) module=CommonCrypto ;;
    esac
    {
        grep "^$module/" "$tmp/headers.txt"
        # The umbrella header of each module that makes it visible, if the
        # module has one (SwiftUI has none).
        while read -r m; do
            for frameworks in "$ios/System/Library/Frameworks" \
                "$mac/System/Library/Frameworks" \
                "$(xcrun --show-sdk-platform-path --sdk iphoneos)/Developer/Library/Frameworks" \
                "$(xcrun --show-sdk-platform-path --sdk macosx)/Developer/Library/Frameworks"; do
                if [ -f "$frameworks/$m.framework/Headers/$m.h" ]; then
                    echo "$m/$m.h"
                    break
                fi
            done
        done < "$tmp/$name-paths.txt"
    } > "$tmp/$name-headers.txt"
    uv run scripts/catalogs/apple_c.py catalog "$tmp/graphs/$module" "$tmp/$name.json" \
        "$module/$module.h" "$tmp/$name-headers.txt" \
        --c-only scripts/catalogs/apple-c-only.json > "$tmp/cpp-$name.json"
done
for name in cryptokit security commoncrypto; do
    mv "$tmp/$name.json" "src/cryptogrep/catalogs/swift/$name.json"
done
for name in security commoncrypto; do
    mv "$tmp/cpp-$name.json" "src/cryptogrep/catalogs/cpp/$name.json"
done
mv "$tmp/apple-c-names.tsv" scripts/catalogs/apple-c-names.tsv
