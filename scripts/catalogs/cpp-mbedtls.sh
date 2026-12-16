#!/bin/sh
# Builds src/cryptogrep/catalogs/cpp/mbedtls.json from the public headers of
# Mbed TLS 4.3.0 (with TF-PSA-Crypto 1.3.0), 3.6.8 and 2.28.10: 4.x made the
# classic crypto API (mbedtls/aes.h, mbedtls/sha256.h, ...) private, and
# 3.0 removed ARC4, Blowfish, MD2, MD4 and XTEA, which code still calls.
# Run from the repository root: sh scripts/catalogs/cpp-mbedtls.sh
# Needs git, python3, jq, uv and a C compiler. Set SRC to a directory
# holding 'mbedtls-4', 'mbedtls-3' and 'mbedtls-2' checkouts at the tags
# (with submodules) to use them instead of cloning.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
. scripts/catalogs/common.sh
URL=https://github.com/Mbed-TLS/mbedtls.git
# Skipped: configuration headers, which stop with #error when included on
# their own, and 2.28's 1.3-era aliases (compat-1.3.h: 785 unprefixed names
# such as aes_init), internal headers and test certificates.
SKIP="--skip *config*.h --skip check_config.h --skip build_info.h \
--skip compat-1.3.h --skip *_internal.h --skip bn_mul.h --skip certs.h \
--skip crypto_adjust_*.h"

# Constants listed: cipher, hash, curve and key types, modes and paddings,
# the selectors of encryption or decryption, of RSA's padding, of SHA-3's
# size and of key wrapping, TLS versions and certificate checks, and PSA's
# algorithms, key types and curve and group families.
# Each release lists those its public headers have: 4.x made cipher.h,
# ecp.h and rsa.h private and dropped the major/minor TLS version
# selectors, which 2.28 has instead of MBEDTLS_SSL_VERSION_*.
COMMON="--constant mbedtls/md.h.MBEDTLS_MD_* --constant mbedtls/pk.h.MBEDTLS_PK_*
--constant psa/crypto_values.h.PSA_ALG_* --constant psa/crypto_values.h.PSA_KEY_TYPE_*
--constant psa/crypto_values.h.PSA_ECC_FAMILY_* --constant psa/crypto_values.h.PSA_DH_FAMILY_*
--constant psa/crypto_extra.h.PSA_ALG_*
--constant mbedtls/ssl.h.MBEDTLS_SSL_VERIFY_NONE
--constant mbedtls/ssl.h.MBEDTLS_SSL_VERIFY_OPTIONAL
--constant mbedtls/ssl.h.MBEDTLS_SSL_VERIFY_REQUIRED
--constant mbedtls/ssl.h.MBEDTLS_SSL_VERIFY_UNSET"
CLASSIC="--constant mbedtls/cipher.h.MBEDTLS_CIPHER_* --constant mbedtls/cipher.h.MBEDTLS_MODE_*
--constant mbedtls/cipher.h.MBEDTLS_PADDING_* --constant mbedtls/ecp.h.MBEDTLS_ECP_DP_*
--constant mbedtls/*.h.MBEDTLS_*_ENCRYPT --constant mbedtls/*.h.MBEDTLS_*_DECRYPT
--constant mbedtls/rsa.h.MBEDTLS_RSA_PKCS_V*
--constant mbedtls/cipher.h.MBEDTLS_ENCRYPT --constant mbedtls/cipher.h.MBEDTLS_DECRYPT
--constant mbedtls/nist_kw.h.MBEDTLS_KW_MODE_*"
SHA3="--constant mbedtls/sha3.h.MBEDTLS_SHA3_*"
VERSIONS="--constant mbedtls/ssl.h.MBEDTLS_SSL_VERSION_*"
OLD_VERSIONS="--constant mbedtls/ssl.h.MBEDTLS_SSL_M*_VERSION_*"

# release TAG DIR VERSION INCLUDES...: flattens the public mbedtls/ and psa/
# headers of the release in $src/DIR with every feature enabled and builds
# $tmp/VERSION.json, listing the constants of $constants.
release() {
    tag=$1 dir=$2 version=$3
    shift 3
    checkout_submodules "$URL" "$tag" "$dir"
    # A copy, since config.py writes into the checkout; inside it, build
    # records the release's commit.
    lib=$tmp/$dir
    cp -R "$src/$dir" "$lib"
    (cd "$lib" && python3 scripts/config.py full)
    if [ -d "$lib/tf-psa-crypto" ]; then
        (cd "$lib/tf-psa-crypto" && python3 scripts/config.py full)
    fi
    inc=$tmp/inc-$version
    mkdir -p "$inc"
    for d in "$@"; do cp -R "$lib/$d/." "$inc/"; done
    # Empty system headers, except the limits the headers test in #if.
    stubs=$tmp/stubs-$version
    grep -rho '^ *# *include *<[^>]*>' "$inc" | sed 's/.*<\(.*\)>/\1/' |
        grep -v '^\(mbedtls\|psa\|tf-psa-crypto\)/' | sort -u | while read -r header; do
            mkdir -p "$stubs/$(dirname "$header")"
            : >"$stubs/$header"
        done
    printf '#define CHAR_BIT 8\n#define INT_MAX 2147483647\n' >"$stubs/limits.h"
    printf '#define SIZE_MAX 18446744073709551615UL\n#define UINT32_MAX 4294967295U\n' >"$stubs/stdint.h"
    stage=$lib/.cryptogrep/include
    for sub in mbedtls psa; do
        if [ -d "$inc/$sub" ]; then
            # shellcheck disable=SC2086
            uv run python scripts/catalogs/flatten_headers.py "$inc" "$sub" "$stubs" "$stage" \
                $SKIP -- -std=c11
        fi
    done
    # The patterns are words of $constants: no file name expansion.
    set -f
    # shellcheck disable=SC2086
    uv run cryptogrep build -l cpp -n "Mbed TLS" --library-version "$version" --grammar c \
        $constants \
        "$stage" >"$tmp/$version.json"
    set +f
}
constants="$COMMON $VERSIONS"
release v4.3.0 mbedtls-4 4.3.0 include tf-psa-crypto/include \
    tf-psa-crypto/drivers/builtin/include tf-psa-crypto/drivers/everest/include \
    tf-psa-crypto/drivers/pqcp/include
constants="$COMMON $CLASSIC $SHA3 $VERSIONS $OLD_VERSIONS"
release v3.6.8 mbedtls-3 3.6.8 include
constants="$COMMON $CLASSIC $OLD_VERSIONS"
release v2.28.10 mbedtls-2 2.28.10 include
uv run scripts/catalogs/merge.py --union "Mbed TLS" \
    "$tmp/4.3.0.json" "$tmp/3.6.8.json" "$tmp/2.28.10.json" >"$tmp/union.json"
# A name that moved between headers is listed once, or one use would give a
# finding per header: in the header that the other includes, and not in
# 3.6's compat-2.x.h, whose 2.x names (mbedtls_sha256_ret) the 2.x headers
# declare.
uv run scripts/catalogs/edit.py once "$tmp/union.json" >"$tmp/once.json"
jq -r '.modules as $m | $m["mbedtls/compat-2.x.h"].symbols[]
    | select(. as $n | [$m | to_entries[] | select(.key != "mbedtls/compat-2.x.h")
    | .value.symbols | index($n)] | any)
    | "mbedtls/compat-2.x.h." + .' "$tmp/once.json" >"$tmp/repeated"
# shellcheck disable=SC2046
uv run scripts/catalogs/edit.py drop "$tmp/once.json" $(cat "$tmp/repeated") >"$tmp/mbedtls.json"
mv "$tmp/mbedtls.json" src/cryptogrep/catalogs/cpp/mbedtls.json
