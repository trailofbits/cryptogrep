#!/bin/sh
# Builds src/cryptogrep/catalogs/javascript/webcrypto.json from the browser
# declarations that TypeScript 5.9.3 ships (lib.dom.d.ts; later TypeScript
# releases no longer ship it).
# Run from the repository root: sh scripts/catalogs/javascript-webcrypto.sh
# Set SRC to a directory holding typescript-5.9.3.tgz to use it instead of
# downloading it.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
. scripts/catalogs/common.sh
npm_package typescript 5.9.3 'sha512-jl1vZzPDinLr9eUt3J/t7V6FgNEw9QjvBPdysz9KfQDD41fQrC2Y4vKQdiaUpFT4bXlb1RHhLpp8wtm6M5TgSw==' typescript
# lib.dom.d.ts declares the whole browser; the Web Crypto API is these
# declarations of it.
mkdir "$tmp/lib"
uv run scripts/catalogs/dts_select.py "$src/typescript/lib/lib.dom.d.ts" \
    crypto Crypto CryptoKey CryptoKeyPair SubtleCrypto Algorithm KeyAlgorithm \
    AesCbcParams AesCtrParams AesDerivedKeyParams AesGcmParams AesKeyAlgorithm \
    AesKeyGenParams EcKeyAlgorithm EcKeyGenParams EcKeyImportParams \
    EcdhKeyDeriveParams EcdsaParams HkdfParams HmacImportParams \
    HmacKeyAlgorithm HmacKeyGenParams JsonWebKey Pbkdf2Params \
    RsaHashedImportParams RsaHashedKeyAlgorithm RsaHashedKeyGenParams \
    RsaKeyAlgorithm RsaKeyGenParams RsaOaepParams RsaPssParams \
    > "$tmp/lib/webcrypto.d.ts"
# A key's algorithm, type and usages say what it is for; `crypto.subtle`
# used on its own (`const s = crypto.subtle`) is a finding.
uv run cryptogrep build -l javascript -n 'Web Crypto' --library-version 5.9.3 \
    --field 'globalThis.CryptoKey.*' \
    --field 'globalThis.Crypto.subtle' \
    "$tmp/lib" > "$tmp/webcrypto.json"
mv "$tmp/webcrypto.json" src/cryptogrep/catalogs/javascript/webcrypto.json
