#include "mbedtls/aes.h"
#include "mbedtls/arc4.h"
#include "mbedtls/ccm.h"
#include "mbedtls/chachapoly.h"
#include "mbedtls/cipher.h"
#include "mbedtls/des.h"
#include "mbedtls/gcm.h"
#include "mbedtls/md.h"
#include "mbedtls/md5.h"
#include "mbedtls/nist_kw.h"
#include "mbedtls/sha256.h"
#include "mbedtls/sha3.h"

void legacy(mbedtls_aes_context *aes, mbedtls_arc4_context *rc4,  // expect: AES | block cipher |  |, RC4 | stream cipher |  |
            const unsigned char *in, unsigned char *out) {
  mbedtls_aes_init(aes);  // expect:  | library |  |
  mbedtls_aes_setkey_enc(aes, in, 128);  // expect: AES-128 | block cipher |  | 128
  mbedtls_aes_crypt_ecb(aes, MBEDTLS_AES_ENCRYPT, in, out);  // expect:  | library |  |, AES-ECB | block cipher | encrypt |
  mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_DES_EDE3_CBC);  // expect: 3DES-3KEY-CBC | block cipher |  | 112, 3DES-3KEY-CBC | block cipher |  | 112
  mbedtls_md_info_from_type(MBEDTLS_MD_MD5);  // expect: MD5 | hash |  |, MD5 | hash |  |
  mbedtls_md_info_from_string("SHA256");  // expect: SHA-256 | hash |  |
  mbedtls_arc4_setup(rc4, in, 16);  // expect: RC4 | stream cipher |  |
  mbedtls_aes_free(aes);  // expect:  | utility | zeroize |
}

void direct(mbedtls_gcm_context *gcm, mbedtls_ccm_context *ccm, mbedtls_des3_context *des3,  // expect:  | AEAD |  |,  | AEAD |  |, 3DES | block cipher |  |
            mbedtls_chachapoly_context *cp, const unsigned char *in, unsigned char *out, size_t n) {  // expect: ChaCha20-Poly1305 | AEAD |  | 256
  mbedtls_sha256(in, n, out, 1);  // expect: SHA-224 | hash | hash |
  mbedtls_md5(in, n, out);  // expect: MD5 | hash | hash |
  mbedtls_gcm_setkey(gcm, MBEDTLS_CIPHER_ID_AES, in, 256);  // expect: AES | block cipher |  |, AES-256-GCM | AEAD |  | 256
  mbedtls_gcm_crypt_and_tag(gcm, MBEDTLS_GCM_DECRYPT, n, in, 12, NULL, 0, in, out, 16, out);  // expect:  | AEAD | decrypt |,  | library |  |
  mbedtls_ccm_setkey(ccm, MBEDTLS_CIPHER_ID_CAMELLIA, in, 128);  // expect: CAMELLIA | block cipher |  |, CAMELLIA-128-CCM | AEAD |  | 128
  mbedtls_des3_set2key_enc(des3, in);  // expect: 3DES-2KEY | block cipher |  | 80
  mbedtls_des3_crypt_cbc(des3, MBEDTLS_DES_ENCRYPT, n, out, in, out);  // expect:  | library |  |, 3DES-CBC | block cipher | encrypt |
  mbedtls_chachapoly_encrypt_and_tag(cp, n, in, NULL, 0, in, out, out);  // expect: ChaCha20-Poly1305 | AEAD | encrypt | 256
  mbedtls_sha3(MBEDTLS_SHA3_256, in, n, out, 32);  // expect:  | library |  |, SHA3-256 | hash | hash |
}

void wrap(mbedtls_nist_kw_context *kw, mbedtls_sha3_context *sha3, const unsigned char *in, unsigned char *out, size_t n) {  // expect: AES-KW or AES-KWP | key wrap |  |, SHA3-224 or SHA3-256 or SHA3-384 or SHA3-512 | hash |  |
  mbedtls_sha3_starts(sha3, MBEDTLS_SHA3_512);  // expect:  | library |  |, SHA3-512 | hash | hash |
  mbedtls_nist_kw_wrap(kw, MBEDTLS_KW_MODE_KW, in, n, out, &n, 40);  // expect:  | library |  |, AES-KW | key wrap | wrap-key |
  mbedtls_nist_kw_unwrap(kw, MBEDTLS_KW_MODE_KWP, in, n, out, &n, 40);  // expect:  | library |  |, AES-KWP | key wrap | unwrap-key |
  mbedtls_nist_kw_free(kw);  // expect:  | utility | zeroize |
}

void generic(mbedtls_cipher_context_t *ctx, mbedtls_md_context_t *md, const unsigned char *in,  // expect:  |  |  |,  |  |  |
             unsigned char *out, size_t n) {
  mbedtls_cipher_setup(ctx, mbedtls_cipher_info_from_string("AES-128-GCM"));  // expect:  | library |  |, AES-128-GCM | AEAD |  | 128
  mbedtls_cipher_setkey(ctx, in, 128, 1);  // expect:  |  | encrypt |
  mbedtls_cipher_setkey(ctx, in, 128, MBEDTLS_ENCRYPT);  // expect:  |  | encrypt |,  | library |  |
  mbedtls_cipher_setkey(ctx, in, 256, MBEDTLS_DECRYPT);  // expect:  |  | decrypt |,  | library |  |
  mbedtls_cipher_set_padding_mode(ctx, MBEDTLS_PADDING_PKCS7);  // expect:  |  | configure |,  | library |  |
  mbedtls_cipher_update(ctx, in, n, out, &n);  // expect:  |  |  |
  mbedtls_md_setup(md, mbedtls_md_info_from_type(MBEDTLS_MD_SHA1), 1);  // expect:  | library |  |, SHA-1 | hash |  |, SHA-1 | hash |  |
  mbedtls_md_hmac_starts(md, in, 16);  // expect: HMAC | MAC | authenticate |
  mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), in, 16, in, n, out);  // expect: HMAC-SHA-256 | MAC | authenticate |, SHA-256 | hash |  |, SHA-256 | hash |  |
}
