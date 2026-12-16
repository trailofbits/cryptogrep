#include <psa/crypto.h>

void psa(mbedtls_svc_key_id_t key, const uint8_t *in, size_t n, uint8_t *out, size_t *len,  // expect:  | key |  |
         psa_hash_operation_t *h) {  // expect:  | hash |  |
  psa_crypto_init();  // expect:  | library |  |
  psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;  // expect:  | key storage |  |
  psa_set_key_type(&attr, PSA_KEY_TYPE_AES);  // expect: AES |  |  | , AES |  | configure |
  psa_set_key_bits(&attr, 128);  // expect:  |  | configure |
  psa_set_key_algorithm(&attr, PSA_ALG_CBC_PKCS7);  // expect:  | block cipher |  | ,  | block cipher | configure |
  psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_ENCRYPT);  // expect:  | key storage | configure |
  psa_generate_key(&attr, &key);  // expect:  | key | generate-key |
  psa_hash_compute(PSA_ALG_SHA_1, in, n, out, 20, len);  // expect: SHA-1 | hash |  | , SHA-1 | hash | hash |
  psa_hash_setup(h, PSA_ALG_SHA_256);  // expect: SHA-256 | hash |  | , SHA-256 | hash | hash |
  psa_hash_update(h, in, n);  // expect:  | hash | hash |
  psa_mac_compute(key, PSA_ALG_HMAC(PSA_ALG_SHA_256), in, n, out, 32, len);  // expect: HMAC-SHA-256 | MAC |  | , HMAC-SHA-256 | MAC | authenticate | , SHA-256 | hash |  |
  psa_mac_compute(key, PSA_ALG_CBC_MAC, in, n, out, 16, len);  // expect: CBC-MAC | MAC |  | , CBC-MAC | MAC | authenticate |
  psa_aead_encrypt(key, PSA_ALG_GCM, in, 12, NULL, 0, in, n, out, n + 16, len);  // expect:  | AEAD |  | ,  | AEAD | encrypt |
  psa_aead_encrypt(key, PSA_ALG_CHACHA20_POLY1305, in, 12, NULL, 0, in, n, out, n + 16, len);  // expect: ChaCha20-Poly1305 | AEAD |  | 256, ChaCha20-Poly1305 | AEAD | encrypt | 256
  psa_cipher_encrypt(key, PSA_ALG_ECB_NO_PADDING, in, n, out, n, len);  // expect:  | block cipher |  | ,  | block cipher | encrypt |
  psa_sign_hash(key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), in, 32, out, 64, len);  // expect: ECDSA-SHA-256 | signature |  | , ECDSA-SHA-256 | signature | sign | , SHA-256 | hash |  |
  psa_verify_hash(key, PSA_ALG_RSA_PKCS1V15_SIGN(PSA_ALG_MD5), in, 16, out, 256);  // expect: MD5 | hash |  | , RSASSA-PKCS1-MD5 | signature |  | , RSASSA-PKCS1-MD5 | signature | verify |
  psa_asymmetric_encrypt(key, PSA_ALG_RSA_OAEP(PSA_ALG_SHA_256), in, n, NULL, 0, out, 256, len);  // expect: RSAES-OAEP-SHA-256 | public-key encryption |  | , RSAES-OAEP-SHA-256 | public-key encryption | encrypt | , SHA-256 | hash |  |
  psa_raw_key_agreement(PSA_ALG_ECDH, key, in, 65, out, 32, len);  // expect: ECDH | key agreement |  | , ECDH | key agreement | derive-key |
  psa_generate_random(out, 32);  // expect:  | RNG | generate-random |
  psa_destroy_key(key);  // expect:  | utility | zeroize |
  mbedtls_psa_crypto_free();  // expect:  | utility | zeroize |
}

void keys(psa_key_attributes_t *attr, psa_key_derivation_operation_t *kdf, uint8_t *out) {  // expect:  |  |  | ,  | key storage |  |
  psa_set_key_type(attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));  // expect:  | domain parameters |  | , EC | key pair |  | , EC |  | configure |
  psa_set_key_type(attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY));  // expect:  | domain parameters |  | , X25519 or X448 | key pair |  | 128 or 224, X25519 or X448 |  | configure | 128 or 224
  psa_set_key_type(attr, PSA_KEY_TYPE_RSA_KEY_PAIR);  // expect: RSA | key pair |  | , RSA |  | configure |
  psa_set_key_bits(attr, 1024);  // expect:  |  | configure |
  psa_key_derivation_setup(kdf, PSA_ALG_HKDF(PSA_ALG_SHA_256));  // expect: HKDF-SHA-256 | KDF |  | , HKDF-SHA-256 | KDF | derive-key | , SHA-256 | hash |  |
  psa_key_derivation_setup(kdf, PSA_ALG_PBKDF2_HMAC(PSA_ALG_SHA_1));  // expect: PBKDF2-SHA-1 | password hash |  | , PBKDF2-SHA-1 | password hash | derive-key | , SHA-1 | hash |  |
  psa_key_derivation_output_bytes(kdf, out, 32);  // expect:  |  | derive-key |
  PSA_HASH_LENGTH(PSA_ALG_SHA_512);  // expect: SHA-512 | hash |  | , SHA-512 | hash | inspect |
}

void key_types(psa_key_attributes_t *attr) {  // expect:  | key storage |  |
  psa_set_key_type(attr, PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1));  // expect:  | domain parameters |  | , EC | public key |  | , EC |  | configure |
  psa_set_key_type(attr, PSA_KEY_TYPE_RSA_PUBLIC_KEY);  // expect: RSA | public key |  | , RSA |  | configure |
  psa_set_key_type(attr, PSA_KEY_TYPE_DH_KEY_PAIR(PSA_DH_FAMILY_RFC7919));  // expect: FFDH | domain parameters |  | , FFDH | key pair |  | , FFDH | key agreement | configure |
  psa_set_key_type(attr, PSA_KEY_TYPE_DH_PUBLIC_KEY(PSA_DH_FAMILY_RFC7919));  // expect: FFDH | domain parameters |  | , FFDH | public key |  | , FFDH | key agreement | configure |
  psa_set_key_type(attr, PSA_KEY_TYPE_PUBLIC_KEY_OF_KEY_PAIR(PSA_KEY_TYPE_RSA_KEY_PAIR));  // expect: RSA | public key |  | , RSA | key pair |  | , RSA |  | configure |
}
