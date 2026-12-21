#include <mbedtls/ecdh.h>
#include <mbedtls/ecp.h>
#include <mbedtls/lms.h>
#include <sodium.h>

void keys(unsigned char *q, unsigned char *n, unsigned char *p) {
  crypto_scalarmult_curve25519_base(q, n);  // expect: X25519 | public key | derive-key | 128
  crypto_scalarmult_curve25519(q, n, p);  // expect: X25519 | key agreement | derive-key | 128
  crypto_sign_ed25519_sk_to_pk(q, n);  // expect: Ed25519 | public key | inspect | 128
  crypto_box_seed_keypair(q, n, p); // expect: NaCl-box | public-key encryption | generate-key | 128
}

void points(unsigned char *q, unsigned char *n, unsigned char *p) {
  crypto_scalarmult_ed25519(q, n, p);  // expect: Edwards25519 | domain parameters | | 128
  crypto_scalarmult_ed25519_noclamp(q, n, p);  // expect: Edwards25519 | domain parameters | | 128
  crypto_scalarmult_ed25519_base_noclamp(q, n);  // expect: Edwards25519 | domain parameters | | 128
  crypto_scalarmult_ristretto255(q, n, p);  // expect: ristretto255 | domain parameters | | 128
  crypto_scalarmult_ristretto255_base(q, n);  // expect: ristretto255 | domain parameters | | 128
}

void ec(mbedtls_ecp_keypair *key,  // expect: EC | key | |
        mbedtls_ecp_group *g,  // expect: EC | domain parameters | |
        mbedtls_mpi *d,  // expect: | library | |
        mbedtls_ecp_point *q,  // expect: EC | | |
        int (*rng)(void *, unsigned char *, size_t), void *state) {
  mbedtls_ecdh_gen_public(g, d, q, rng, state);  // expect: ECDH | key agreement | generate-key |
  mbedtls_ecp_keypair_calc_public(key, rng, state);  // expect: EC | public key | derive-key |
}

void lms(mbedtls_lms_private_t *sk,  // expect: LMS-SHA-256 | private key | |
         mbedtls_lms_public_t *pk,  // expect: LMS-SHA-256 | public key | |
         unsigned char *out, size_t n, size_t *len) {
  mbedtls_lms_calculate_public_key(pk, sk);  // expect: LMS-SHA-256 | public key | derive-key |
  mbedtls_lms_export_public_key(pk, out, n, len);  // expect: LMS-SHA-256 | public key | serialize |
}
