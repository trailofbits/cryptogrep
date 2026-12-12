#!/bin/sh
# Builds src/cryptogrep/catalogs/cpp/openssl.json from OpenSSL's public
# headers. Run from the repository root: sh scripts/catalogs/cpp-openssl.sh
# Needs git, perl, make and a C compiler. Set SRC to a directory holding an
# 'openssl' checkout at the tag to use it instead of cloning.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
. scripts/catalogs/common.sh
TAG=openssl-3.6.5
checkout https://github.com/openssl/openssl.git "$TAG" openssl
lib=$src/openssl
if [ -n "${SRC:-}" ]; then
    # The next steps write into the checkout: build from a copy of SRC's.
    git clone -q --no-checkout "$lib" "$tmp/openssl"
    git -C "$tmp/openssl" checkout -q "$(git -C "$lib" rev-parse HEAD)"
    lib=$tmp/openssl
fi
# Generate the headers that are templates (*.h.in), as 'make install' would.
(cd "$lib" && perl Configure >/dev/null && make build_generated >/dev/null)
# Enable every optional feature, so that no declaration is left out, except
# KTLS, which needs Linux headers.
perl -0pi -e 's/^# *ifndef (OPENSSL_NO_(?!KTLS\b)\w+)\n# *define \1\n# *endif\n//mg' \
    "$lib/include/openssl/configuration.h"
# Empty system headers: declarations no longer depend on the build platform.
stubs=$tmp/stubs
grep -ho '^ *# *include *<[^>]*>' "$lib"/include/openssl/*.h | sed 's/.*<\(.*\)>/\1/' |
    grep -v '^openssl/' | sort -u | while read -r header; do
        mkdir -p "$stubs/$(dirname "$header")"
        : >"$stubs/$header"
    done
echo '#define INT_MAX 2147483647' >"$stubs/limits.h"
# Inside the checkout, so that build records its commit. Every deprecated
# declaration is kept: older code still calls them.
stage=$lib/.cryptogrep/include
uv run python scripts/catalogs/flatten_headers.py "$lib/include" openssl "$stubs" "$stage" \
    -- -std=c11 -DOPENSSL_API_COMPAT=0x00908000L
# Constants listed: protocol versions; NIDs of hash functions, MACs, KDFs,
# password-based encryption schemes, ciphers, signature algorithms, key types,
# curves and groups (those with a registry ID); EVP_PKEY_* key types; and the
# selectors that calls' argument rules map (RSA paddings, ENCRYPT/DECRYPT,
# cipher mode flags). Not SSL_OP_* (bit masks), SSL_VERIFY_*, SN_*/LN_*
# names, error codes or OSSL_*_PARAM_* names.
uv run cryptogrep build -l cpp -n OpenSSL --library-version 3.6.5 --grammar c \
    --constant 'openssl/ssl2.h.SSL2_VERSION' \
    --constant 'openssl/prov_ssl.h.SSL3_VERSION' \
    --constant 'openssl/prov_ssl.h.*TLS1_*VERSION' \
    --constant 'openssl/obj_mac.h.NID_md[245]*' \
    --constant 'openssl/obj_mac.h.NID_mdc2*' \
    --constant 'openssl/obj_mac.h.NID_sha[0-9]*' \
    --constant 'openssl/obj_mac.h.NID_shake*' \
    --constant 'openssl/obj_mac.h.NID_sm3*' \
    --constant 'openssl/obj_mac.h.NID_ripemd160*' \
    --constant 'openssl/obj_mac.h.NID_whirlpool' \
    --constant 'openssl/obj_mac.h.NID_blake2*' \
    --constant 'openssl/obj_mac.h.NID_hmac' \
    --constant 'openssl/obj_mac.h.NID_hmac_*' \
    --constant 'openssl/obj_mac.h.NID_hmacWith[MS]*' \
    --constant 'openssl/obj_mac.h.NID_cmac' \
    --constant 'openssl/obj_mac.h.NID_poly1305' \
    --constant 'openssl/obj_mac.h.NID_siphash' \
    --constant 'openssl/obj_mac.h.NID_kmac*' \
    --constant 'openssl/obj_mac.h.NID_id_PasswordBasedMAC' \
    --constant 'openssl/obj_mac.h.NID_pbmac1' \
    --constant 'openssl/obj_mac.h.NID_hkdf' \
    --constant 'openssl/obj_mac.h.NID_HKDF_*' \
    --constant 'openssl/obj_mac.h.NID_id_scrypt' \
    --constant 'openssl/obj_mac.h.NID_tls1_prf' \
    --constant 'openssl/obj_mac.h.NID_sshkdf' \
    --constant 'openssl/obj_mac.h.NID_sskdf' \
    --constant 'openssl/obj_mac.h.NID_x94[23]kdf' \
    --constant 'openssl/obj_mac.h.NID_x963kdf' \
    --constant 'openssl/obj_mac.h.NID_id_pbkdf2' \
    --constant 'openssl/obj_mac.h.NID_pbes2' \
    --constant 'openssl/obj_mac.h.NID_pbeWith*' \
    --constant 'openssl/obj_mac.h.NID_pbe_With*' \
    --constant 'openssl/obj_mac.h.NID_aes_*_ecb' \
    --constant 'openssl/obj_mac.h.NID_aes_*_cbc' \
    --constant 'openssl/obj_mac.h.NID_aes_*_ofb128' \
    --constant 'openssl/obj_mac.h.NID_aes_*_cfb*' \
    --constant 'openssl/obj_mac.h.NID_aes_*_ctr' \
    --constant 'openssl/obj_mac.h.NID_aes_*_gcm' \
    --constant 'openssl/obj_mac.h.NID_aes_*_ccm' \
    --constant 'openssl/obj_mac.h.NID_aes_*_ocb' \
    --constant 'openssl/obj_mac.h.NID_aes_*_xts' \
    --constant 'openssl/obj_mac.h.NID_aes_*_siv' \
    --constant 'openssl/obj_mac.h.NID_aes_*_cbc_hmac_sha1' \
    --constant 'openssl/obj_mac.h.NID_aes_*_cbc_hmac_sha256' \
    --constant 'openssl/obj_mac.h.NID_id_aes*_wrap*' \
    --constant 'openssl/obj_mac.h.NID_aria_*' \
    --constant 'openssl/obj_mac.h.NID_camellia_*_[!w]??' \
    --constant 'openssl/obj_mac.h.NID_camellia_*_cfb*' \
    --constant 'openssl/obj_mac.h.NID_camellia_*_ofb128' \
    --constant 'openssl/obj_mac.h.NID_seed_*' \
    --constant 'openssl/obj_mac.h.NID_sm4_*' \
    --constant 'openssl/obj_mac.h.NID_des_[eo]*' \
    --constant 'openssl/obj_mac.h.NID_des_c[bf]*' \
    --constant 'openssl/obj_mac.h.NID_desx_cbc' \
    --constant 'openssl/obj_mac.h.NID_rc2_*' \
    --constant 'openssl/obj_mac.h.NID_rc4*' \
    --constant 'openssl/obj_mac.h.NID_rc5_*' \
    --constant 'openssl/obj_mac.h.NID_bf_*' \
    --constant 'openssl/obj_mac.h.NID_cast5_*' \
    --constant 'openssl/obj_mac.h.NID_idea_*' \
    --constant 'openssl/obj_mac.h.NID_chacha20*' \
    --constant 'openssl/obj_mac.h.NID_rsaEncryption' \
    --constant 'openssl/obj_mac.h.NID_rsa' \
    --constant 'openssl/obj_mac.h.NID_rsaesOaep' \
    --constant 'openssl/obj_mac.h.NID_rsassaPss' \
    --constant 'openssl/obj_mac.h.NID_RSA_SHA3_*' \
    --constant 'openssl/obj_mac.h.NID_dsa' \
    --constant 'openssl/obj_mac.h.NID_dsa_2' \
    --constant 'openssl/obj_mac.h.NID_dsaWithSHA1*' \
    --constant 'openssl/obj_mac.h.NID_dsa_with_SHA*' \
    --constant 'openssl/obj_mac.h.NID_ecdsa_with_SHA*' \
    --constant 'openssl/obj_mac.h.NID_dhKeyAgreement' \
    --constant 'openssl/obj_mac.h.NID_dhpublicnumber' \
    --constant 'openssl/obj_mac.h.NID_X9_62_id_ecPublicKey' \
    --constant 'openssl/obj_mac.h.NID_sm2' \
    --constant 'openssl/obj_mac.h.NID_SM2_with_SM3' \
    --constant 'openssl/obj_mac.h.NID_X25519' \
    --constant 'openssl/obj_mac.h.NID_X448' \
    --constant 'openssl/obj_mac.h.NID_ED25519' \
    --constant 'openssl/obj_mac.h.NID_ED448' \
    --constant 'openssl/obj_mac.h.NID_ML_DSA_*' \
    --constant 'openssl/obj_mac.h.NID_HASH_ML_DSA_*' \
    --constant 'openssl/obj_mac.h.NID_SLH_DSA_*' \
    --constant 'openssl/obj_mac.h.NID_ML_KEM_*' \
    --constant 'openssl/obj_mac.h.NID_X9_62_prime192v1' \
    --constant 'openssl/obj_mac.h.NID_X9_62_prime256v1' \
    --constant 'openssl/obj_mac.h.NID_secp160r1' \
    --constant 'openssl/obj_mac.h.NID_secp224r1' \
    --constant 'openssl/obj_mac.h.NID_secp256k1' \
    --constant 'openssl/obj_mac.h.NID_secp384r1' \
    --constant 'openssl/obj_mac.h.NID_secp521r1' \
    --constant 'openssl/obj_mac.h.NID_sect163k1' \
    --constant 'openssl/obj_mac.h.NID_sect163r2' \
    --constant 'openssl/obj_mac.h.NID_sect233*' \
    --constant 'openssl/obj_mac.h.NID_sect283*' \
    --constant 'openssl/obj_mac.h.NID_sect409*' \
    --constant 'openssl/obj_mac.h.NID_sect571*' \
    --constant 'openssl/obj_mac.h.NID_brainpool*' \
    --constant 'openssl/obj_mac.h.NID_ffdhe*' \
    --constant 'openssl/obj_mac.h.NID_modp_*' \
    --constant 'openssl/evp.h.EVP_PKEY_RSA*' \
    --constant 'openssl/evp.h.EVP_PKEY_DSA*' \
    --constant 'openssl/evp.h.EVP_PKEY_DH' \
    --constant 'openssl/evp.h.EVP_PKEY_DHX' \
    --constant 'openssl/evp.h.EVP_PKEY_EC' \
    --constant 'openssl/evp.h.EVP_PKEY_SM2' \
    --constant 'openssl/evp.h.EVP_PKEY_HMAC' \
    --constant 'openssl/evp.h.EVP_PKEY_CMAC' \
    --constant 'openssl/evp.h.EVP_PKEY_SCRYPT' \
    --constant 'openssl/evp.h.EVP_PKEY_TLS1_PRF' \
    --constant 'openssl/evp.h.EVP_PKEY_HKDF' \
    --constant 'openssl/evp.h.EVP_PKEY_POLY1305' \
    --constant 'openssl/evp.h.EVP_PKEY_SIPHASH' \
    --constant 'openssl/evp.h.EVP_PKEY_X25519' \
    --constant 'openssl/evp.h.EVP_PKEY_X448' \
    --constant 'openssl/evp.h.EVP_PKEY_ED25519' \
    --constant 'openssl/evp.h.EVP_PKEY_ED448' \
    --constant 'openssl/evp.h.EVP_PKEY_ML_DSA_*' \
    --constant 'openssl/evp.h.EVP_PKEY_SLH_DSA_*' \
    --constant 'openssl/rsa.h.RSA_*PADDING' \
    --constant 'openssl/aes.h.AES_*CRYPT' \
    --constant 'openssl/blowfish.h.BF_*CRYPT' \
    --constant 'openssl/camellia.h.CAMELLIA_*CRYPT' \
    --constant 'openssl/cast.h.CAST_*CRYPT' \
    --constant 'openssl/des.h.DES_*CRYPT' \
    --constant 'openssl/idea.h.IDEA_*CRYPT' \
    --constant 'openssl/rc2.h.RC2_*CRYPT' \
    --constant 'openssl/rc5.h.RC5_*CRYPT' \
    --constant 'openssl/evp.h.EVP_CIPH_*_MODE' \
    "$stage" >"$tmp/openssl.json"
mv "$tmp/openssl.json" src/cryptogrep/catalogs/cpp/openssl.json
