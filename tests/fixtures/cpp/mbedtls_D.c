#include "mbedtls/rsa.h"
#include "mbedtls/ecp.h"
#include "mbedtls/ecdh.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/pk.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/hkdf.h"
#include "mbedtls/pkcs5.h"
#include "mbedtls/md.h"
#include "mbedtls/bignum.h"
#include "mbedtls/havege.h"
#include "mbedtls/entropy_poll.h"

void keys(mbedtls_rsa_context *rsa, mbedtls_ecp_group *grp, mbedtls_ecdsa_context *ecdsa,  // expect: EC | domain parameters |  |, ECDSA | signature |  |, RSA | key |  |
          mbedtls_pk_context *pk, const unsigned char *in, unsigned char *out, size_t *len) {  // expect:  | key |  |
  mbedtls_rsa_gen_key(rsa, NULL, NULL, 1024, 65537);  // expect: RSA-1024 |  | generate-key | 80
  mbedtls_rsa_set_padding(rsa, MBEDTLS_RSA_PKCS_V21, MBEDTLS_MD_SHA256);  // expect:  | library |  |, RSAES-OAEP-SHA-256 | public-key encryption | configure |, RSASSA-PSS-SHA-256 | signature | configure |, SHA-256 | hash |  |
  mbedtls_rsa_rsassa_pss_sign(rsa, NULL, NULL, MBEDTLS_MD_SHA256, 32, in, out);  // expect: RSASSA-PSS-SHA-256 | signature | sign |, SHA-256 | hash |  |
  mbedtls_rsa_pkcs1_encrypt(rsa, NULL, NULL, 16, in, out);  // expect: RSA | public-key encryption | encrypt |
  mbedtls_ecp_group_load(grp, MBEDTLS_ECP_DP_SECP192R1);  // expect: P-192 | domain parameters |  | 80, P-192 | domain parameters |  | 80
  mbedtls_ecdsa_genkey(ecdsa, MBEDTLS_ECP_DP_SECP256R1, NULL, NULL);  // expect: ECDSA-P-256 | signature | generate-key | 128, P-256 | domain parameters |  | 128
  mbedtls_ecdsa_write_signature(ecdsa, MBEDTLS_MD_SHA256, in, 32, out, 72, len, NULL, NULL);  // expect: ECDSA-SHA-256 | signature | sign |, SHA-256 | hash |  |
  mbedtls_pk_setup(pk, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY));  // expect: EC |  |  |, EC | key |  |, EC | key | configure |
  mbedtls_pk_parse_key(pk, in, 100, NULL, 0, NULL, NULL);  // expect:  | private key | parse |
  mbedtls_pk_sign(pk, MBEDTLS_MD_SHA384, in, 48, out, 128, len, NULL, NULL);  // expect:  | signature | sign |, SHA-384 | hash |  |
  mbedtls_pk_write_pubkey_pem(pk, out, 512);  // expect:  | public key | serialize |
}

void agree(mbedtls_ecdh_context *ecdh, unsigned char *out, size_t *len) {  // expect: ECDH | key agreement |  |
  mbedtls_ecdh_setup(ecdh, MBEDTLS_ECP_DP_CURVE25519);  // expect: Curve25519 | domain parameters |  | 128, X25519 | key agreement | configure | 128
  mbedtls_ecdh_calc_secret(ecdh, len, out, 32, NULL, NULL);  // expect: ECDH | key agreement | derive-key |
}

void random_and_kdf(mbedtls_ctr_drbg_context *drbg, mbedtls_entropy_context *entropy,  // expect:  | RNG |  |, CTR_DRBG | RNG |  |
                    const unsigned char *in, unsigned char *out) {
  mbedtls_entropy_init(entropy);  // expect:  | library |  |
  mbedtls_ctr_drbg_seed(drbg, mbedtls_entropy_func, entropy, NULL, 0);  // expect:  | RNG | generate-random |, CTR_DRBG | RNG | configure |
  mbedtls_ctr_drbg_random(drbg, out, 32);  // expect: CTR_DRBG | RNG | generate-random |
  mbedtls_hkdf(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), NULL, 0, in, 32, NULL, 0, out, 32);  // expect: HKDF-SHA-256 | KDF | derive-key |, SHA-256 | hash |  |, SHA-256 | hash |  |
  mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA1, in, 8, in, 8, 1000, 16, out);  // expect: PBKDF2-SHA-1 | password hash | derive-key |, SHA-1 | hash |  |
  mbedtls_mpi_lt_mpi_ct(NULL, NULL, NULL);  // expect:  | utility | compare |
}

void round2(mbedtls_rsa_context *rsa, mbedtls_havege_state *hs, unsigned char *out, size_t *len) {  // expect: HAVEGE | RNG |  |, RSA | key |  |
  mbedtls_rsa_init(rsa);  // expect: RSA |  | configure |
  mbedtls_rsa_init(rsa, MBEDTLS_RSA_PKCS_V21, MBEDTLS_MD_SHA256);  // expect:  | library |  |, RSAES-OAEP-SHA-256 | public-key encryption | configure |, RSASSA-PSS-SHA-256 | signature | configure |, SHA-256 | hash |  |
  mbedtls_rsa_init(rsa, MBEDTLS_RSA_PKCS_V15, MBEDTLS_MD_NONE);  // expect:  | library |  |,  | library |  |, RSAES-PKCS1 | public-key encryption | configure |, RSASSA-PKCS1 | signature | configure |
  mbedtls_havege_random(hs, out, 32);  // expect: HAVEGE | RNG | generate-random |
  mbedtls_havege_poll(hs, out, 32, len);  // expect: HAVEGE | RNG | generate-random |
  mbedtls_rsa_free(rsa);  // expect:  | utility | zeroize |
}

void review(mbedtls_rsa_context *rsa, const unsigned char *h, const unsigned char *sig) {  // expect: RSA | key |  |
  mbedtls_rsa_rsassa_pss_verify_ext(rsa, MBEDTLS_MD_SHA256, 32, h, MBEDTLS_MD_SHA1, 32, sig);  // expect: RSASSA-PSS-SHA-256 | signature | verify |, SHA-256 | hash |  |, SHA-1 | hash |  |
}

void review_det(mbedtls_ecdsa_context *ec, const unsigned char *h, unsigned char *sig, size_t *len) {  // expect: ECDSA | signature |  |
  mbedtls_ecdsa_write_signature_det(ec, h, 32, sig, len, MBEDTLS_MD_SHA256);  // expect: ECDSA-deterministic-SHA-256 | signature | sign |, SHA-256 | hash |  |
}

void pkcs1_encryption_hash(mbedtls_rsa_context *rsa) {  // expect: RSA | key |  |
  mbedtls_rsa_set_padding(rsa, MBEDTLS_RSA_PKCS_V15, MBEDTLS_MD_SHA256);  // expect:  | library |  |, RSAES-PKCS1 | public-key encryption | configure |, RSASSA-PKCS1-SHA-256 | signature | configure |, SHA-256 | hash |  |
  mbedtls_rsa_init(rsa, MBEDTLS_RSA_PKCS_V15, MBEDTLS_MD_SHA256);  // expect:  | library |  |, RSAES-PKCS1 | public-key encryption | configure |, RSASSA-PKCS1-SHA-256 | signature | configure |, SHA-256 | hash |  |
}
