#!/bin/sh
# Prints, one per line and sorted, MODULE and every framework module of the
# iOS and macOS SDKs of the selected Xcode, and of their platforms'
# developer frameworks (XCTest), whose import makes NAME visible to Swift
# code: `import Foundation` makes Security's SecRandomCopyBytes visible,
# `import CryptoKit` does not. Each module is checked by type-checking a
# file that imports it and names NAME (a few minutes).
# Run on macOS: sh scripts/catalogs/apple_modules.sh Security SecRandomCopyBytes
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
{
    echo "$1"
    for sdk in iphoneos macosx; do
        path=$(xcrun --show-sdk-path --sdk $sdk)
        version=$(xcrun --show-sdk-version --sdk $sdk)
        developer=$(xcrun --show-sdk-platform-path --sdk $sdk)/Developer/Library/Frameworks
        case $sdk in
            iphoneos) target=arm64-apple-ios$version ;;
            *) target=arm64-apple-macos$version ;;
        esac
        mkdir "$tmp/$sdk"
        for framework in "$path"/System/Library/Frameworks/*.framework \
            "$developer"/*.framework; do
            module=${framework##*/}
            echo "${module%.framework}"
        done | xargs -P 8 -I {} sh -c '
            # The file is named apart from the module: a file named after
            # a module belongs to it, and its import is ignored.
            mkdir "$5/$1"
            file="$5/$1/probe.swift"
            printf "import %s\nlet _: Any = %s\n" "$1" "$4" > "$file"
            if xcrun swiftc -typecheck -sdk "$2" -target "$3" -F "$6" "$file" > /dev/null 2>&1; then
                echo "$1"
            fi
        ' probe {} "$path" "$target" "$2" "$tmp/$sdk" "$developer"
    done
} | sort -u
