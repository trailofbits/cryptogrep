#!/bin/sh
# Builds src/cryptogrep/catalogs/cpp/windows-cryptoapi.json and
# windows-cng.json from the Windows SDK headers of the NuGet package
# Microsoft.Windows.SDK.CPP. Run from the repository root:
#   sh scripts/catalogs/cpp-windows.sh
# Needs curl, unzip, jq, openssl, uv and a C compiler, on any system. Set SRC to a
# directory holding the package file to use it instead of downloading it;
# its SHA-512 is checked either way. Set WINDOWS_SDK to an installed SDK
# (the directory holding Include/<version>) of the same version to use its
# headers instead. Only the names and values derived from the headers are
# shipped, never the headers.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
. scripts/catalogs/common.sh
VERSION=10.0.28000.3231
SDK=10.0.28000.0
if [ -n "${WINDOWS_SDK:-}" ]; then
    headers=$WINDOWS_SDK/Include/$SDK
else
    nuget_package Microsoft.Windows.SDK.CPP "$VERSION" \
        '9P8bGWfFpO2aAINCVrk7Wg4/KzX4BBSMbrgJSfIq1ida7pMdiA8x1IPvNKCxCg7VQfGqGy7Zz12wK+C3tC4c2w==' \
        sdk "c/Include/$SDK/um/*" "c/Include/$SDK/shared/*"
    headers=$src/sdk/c/Include/$SDK
fi
if [ ! -f "$headers/um/wincrypt.h" ]; then
    echo "'$headers' holds no Windows SDK $SDK headers" >&2
    exit 1
fi
inc=$tmp/include
mkdir -p "$inc"
cp "$headers"/um/*.h "$headers"/shared/*.h "$inc/"
# Empty C runtime and compiler headers (vcruntime.h, stdarg.h, ...): the
# crypto declarations do not depend on them.
stubs=$tmp/stubs
mkdir -p "$stubs"
sed -n 's/^ *# *include *<\([^>]*\)>.*/\1/p' "$inc"/*.h | sort -u | while read -r header; do
    if [ ! -e "$inc/$header" ]; then
        mkdir -p "$stubs/$(dirname "$header")"
        : >"$stubs/$header"
    fi
done
# A 64-bit desktop build with UNICODE: CryptAcquireContext is an
# alias of CryptAcquireContextW. dpapi.h uses winapifamily.h without
# including it, and bcrypt.h and ncrypt.h use the SAL annotations (_In_)
# of sal.h without including it. SCHANNEL_USE_BLACKLISTS, which code
# defines to use them, adds SCH_CREDENTIALS and its types to schannel.h.
stage=$tmp/stage
uv run python scripts/catalogs/flatten_headers.py "$inc" . "$stubs" "$stage" \
    --only Windows.h --only wincrypt.h --only dpapi.h --only WinTrust.h \
    --only schannel.h --only bcrypt.h --only ncrypt.h -- \
    -D_WIN32 -D_WIN64 -D_M_AMD64 -D_MSC_VER=1944 -D_WIN32_WINNT=0x0A00 \
    -DNTDDI_VERSION=0x0A000010 -DWINAPI_FAMILY=WINAPI_FAMILY_DESKTOP_APP \
    -DUNICODE -D_UNICODE -DSCHANNEL_USE_BLACKLISTS -include winapifamily.h -include sal.h
# Constants listed: algorithm identifiers (CALG_*, BCRYPT_*_ALGORITHM,
# NCRYPT_*_ALGORITHM and their groups, the Windows 10 algorithm handles,
# CNG's key derivations and parameter sets), chaining modes, curve names,
# paddings, provider types and names, key pair kinds (AT_*), the schannel
# protocol and credential flags, the key-size flags of CryptGenKey, the
# chain policies, the controls of CryptMsgControl, and the flags that make a
# hash handle HMAC or pick the system's random generator. Fields listed:
# those of the schannel credentials that choose protocols and checks.
# Each library is built from all the headers, so that a header's paths
# include the headers of the other library that include it (wincrypt.h
# includes bcrypt.h), and keeps only its own modules.
build() {
    uv run cryptogrep build -l cpp -n "$1" --library-version "$SDK" --grammar c \
        --constant '*.h.CALG_*' --constant '*.h.PROV_*' --constant '*.h.MS_*PROV*' \
        --constant '*.h.BCRYPT_*_ALGORITHM' --constant '*.h.BCRYPT_CHAIN_MODE_*' \
        --constant '*.h.BCRYPT_ECC_CURVE_*' --constant '*.h.BCRYPT_PAD_*' \
        --constant '*.h.NCRYPT_*_ALGORITHM' \
        --constant '*.h.SP_PROT_*' --constant '*.h.SCH_CRED_*' \
        --constant '*.h.RSA*BIT_KEY' --constant '*.h.CERT_CHAIN_POLICY_*' \
        --constant '*.h.BCRYPT_KDF_*' --constant '*.h.BCRYPT_*_ALG_HANDLE' \
        --constant '*.h.BCRYPT_*_PARAMETER_SET_*' --constant '*.h.NCRYPT_*_ALGORITHM_GROUP' \
        --constant '*.h.BCRYPT_BLOCK_PADDING' --constant '*.h.NCRYPT_PAD_*_FLAG' \
        --constant '*.h.NCRYPT_NO_PADDING_FLAG' \
        --constant '*.h.BCRYPT_ALG_HANDLE_HMAC_FLAG' \
        --constant '*.h.BCRYPT_USE_SYSTEM_PREFERRED_RNG' \
        --constant '*.h.CRYPT_OAEP' --constant '*.h.AT_KEYEXCHANGE' \
        --constant '*.h.AT_SIGNATURE' --constant '*.h.CMSG_CTRL_*' \
        --field 'schannel.h.SCHANNEL_CRED::grbitEnabledProtocols' \
        --field 'schannel.h.SCHANNEL_CRED::dwMinimumCipherStrength' \
        --field 'schannel.h.SCHANNEL_CRED::dwFlags' \
        --field 'schannel.h.SCH_CREDENTIALS::dwFlags' \
        --field 'schannel.h.TLS_PARAMETERS::grbitDisabledProtocols' \
        "$stage" >"$tmp/build.json"
    shift
    # Not crypto: status types that every Windows API uses. Names that two
    # headers declare are listed once, or one use would give two findings:
    # CryptoAPI's handle types, which ncrypt.h repeats, stay in wincrypt.h,
    # and the blob types stay in dpapi.h, which wincrypt.h includes.
    jq -r '.modules["dpapi.h"].symbols[] | "wincrypt.h." + .' "$tmp/build.json" >"$tmp/repeated"
    # shellcheck disable=SC2046
    uv run scripts/catalogs/edit.py drop "$tmp/build.json" \
        '*.HRESULT' '*.NTSTATUS' '*.PNTSTATUS' '*.SECURITY_STATUS' \
        'ncrypt.h.HCRYPTPROV' 'ncrypt.h.HCRYPTKEY' 'ncrypt.h.HCRYPTHASH' \
        $(cat "$tmp/repeated") >"$tmp/dropped.json"
    uv run scripts/catalogs/edit.py keep "$tmp/dropped.json" "$@" >"$tmp/kept.json"
    # Windows file names are case-insensitive, and code writes both the
    # SDK's spelling and lower case: each module's paths get the lower-case
    # names too.
    for module in $(jq -r '.modules | keys[]' "$tmp/kept.json"); do
        jq -r --arg m "$module" '.modules[$m].paths // [$m] | .[], (.[] | ascii_downcase)' \
            "$tmp/kept.json" | sort -u >"$tmp/paths"
        uv run scripts/catalogs/edit.py paths "$tmp/kept.json" "$module" "$tmp/paths" \
            >"$tmp/next.json"
        mv "$tmp/next.json" "$tmp/kept.json"
    done
}
build "Windows CryptoAPI" wincrypt.h dpapi.h WinTrust.h schannel.h
mv "$tmp/kept.json" "$tmp/windows-cryptoapi.json"
build "Windows CNG" bcrypt.h ncrypt.h
mv "$tmp/kept.json" "$tmp/windows-cng.json"
mv "$tmp/windows-cryptoapi.json" "$tmp/windows-cng.json" src/cryptogrep/catalogs/cpp/
