#include <sodium.h>

void f(unsigned char *c, const unsigned char *m, unsigned long long n,
       const unsigned char *nonce, unsigned char *k, unsigned char *pk,
       unsigned char *sk, const char *pw) {
  if (sodium_init() < 0) return;  // expect:  | library |  |
  crypto_secretbox_easy(c, m, n, nonce, k);  // expect: XSalsa20-Poly1305 | AEAD | encrypt | 256
  crypto_box_keypair(pk, sk);  // expect: NaCl-box | public-key encryption | generate-key | 128
  crypto_box_easy(c, m, n, nonce, pk, sk);  // expect: NaCl-box | public-key encryption | encrypt | 128
  crypto_aead_aes256gcm_encrypt(c, NULL, m, n, NULL, 0, NULL, nonce, k);  // expect: AES-256-GCM | AEAD | encrypt | 256
  crypto_sign_detached(c, NULL, m, n, sk);  // expect: Ed25519 | signature | sign | 128
  crypto_generichash(c, 32, m, n, NULL, 0);  // expect: BLAKE2b |  | hash |
  crypto_hash_sha256(c, m, n);  // expect: SHA-256 | hash | hash |
  crypto_pwhash(k, 32, pw, 8, nonce, crypto_pwhash_OPSLIMIT_INTERACTIVE,  // expect: Argon2i | password hash | derive-key |
                crypto_pwhash_MEMLIMIT_INTERACTIVE, crypto_pwhash_ALG_ARGON2I13);  // expect: Argon2i | password hash |  |
  crypto_pwhash(k, 32, pw, 8, nonce, 2, 67108864, crypto_pwhash_ALG_DEFAULT);  // expect: Argon2id | password hash |  |, Argon2id | password hash | derive-key |
  crypto_kem_mlkem768_keypair(pk, sk);  // expect: ML-KEM-768 | KEM | generate-key | 192
  crypto_secretbox_noncebytes();  // expect: XSalsa20-Poly1305 | AEAD | inspect | 256
  randombytes_buf(k, 32);  // expect:  | RNG | generate-random |
  sodium_memzero(k, 32);  // expect:  | utility | zeroize |
}

void attention(unsigned char *c, const unsigned char *m, unsigned long long n,
               const unsigned char *nonce, unsigned char *k, unsigned char *pk,
               unsigned char *sk, const char *pw, char *str) {
  crypto_box_beforenm(k, pk, sk);  // expect: NaCl-box | public-key encryption | derive-key | 128
  crypto_box_easy_afternm(c, m, n, nonce, k);  // expect: XSalsa20-Poly1305 | AEAD | encrypt | 256
  crypto_box_open_afternm(c, m, n, nonce, k);  // expect: XSalsa20-Poly1305 | AEAD | decrypt | 256
  crypto_box_curve25519xchacha20poly1305_easy(c, m, n, nonce, pk, sk);  // expect: curve25519xchacha20poly1305 | public-key encryption | encrypt | 128
  crypto_box_seal(c, m, n, pk);  // expect: NaCl-box | public-key encryption | encrypt | 128
  crypto_kx_client_session_keys(k, k, pk, sk, pk);  // expect: BLAKE2b | hash | derive-key |, X25519 | key agreement | derive-key | 128
  crypto_kem_enc(c, k, pk);  // expect: X-Wing | KEM | encapsulate |
  crypto_secretstream_xchacha20poly1305_state st;  // expect: XChaCha20-Poly1305 | AEAD |  | 256
  crypto_secretstream_xchacha20poly1305_init_push(&st, c, k);  // expect: XChaCha20-Poly1305 | AEAD | encrypt | 256
  crypto_secretstream_xchacha20poly1305_push(&st, c, NULL, m, n, NULL, 0,  // expect: XChaCha20-Poly1305 | AEAD | encrypt | 256
                                             crypto_secretstream_xchacha20poly1305_TAG_FINAL);
  crypto_ipcrypt_encrypt(c, m, k);  // expect: ipcrypt-deterministic | block cipher | encrypt | 128
  crypto_ipcrypt_ndx_encrypt(c, m, nonce, k);  // expect: ipcrypt-ndx | block cipher | encrypt | 128
  crypto_core_hsalsa20(c, nonce, k, NULL);  // expect: XSalsa20 | stream cipher | derive-key | 256
  crypto_core_ed25519_add(c, m, pk);  // expect: Edwards25519 | domain parameters |  | 128
  crypto_generichash_state h;  // expect: BLAKE2b |  |  |
  crypto_generichash_init(&h, k, 32, 32);  // expect: BLAKE2b |  | hash |
  crypto_generichash_update(&h, m, n);  // expect: BLAKE2b |  | hash |
  crypto_scalarmult_base(pk, sk);  // expect: X25519 | public key | derive-key | 128
  crypto_scalarmult(k, sk, pk);  // expect: X25519 | key agreement | derive-key | 128
  crypto_scalarmult_ed25519_base(pk, sk);  // expect: Edwards25519 | domain parameters |  | 128
  crypto_sign_ed25519_pk_to_curve25519(pk, pk);  // expect: X25519 | public key | derive-key | 128
  crypto_auth(c, m, n, k);  // expect: HMAC-SHA-512 | MAC | authenticate |
  crypto_auth_hmacsha256_verify(c, m, n, k);  // expect: HMAC-SHA-256 | MAC | verify |
  crypto_shorthash(c, m, n, k);  // expect: SipHash | MAC | authenticate |
  crypto_pwhash_str(str, pw, 8, crypto_pwhash_OPSLIMIT_INTERACTIVE,  // expect: Argon2id | password hash | hash |
                    crypto_pwhash_MEMLIMIT_INTERACTIVE);
  crypto_pwhash_str_verify(str, pw, 8);  // expect: Argon2i or Argon2id | password hash | verify |
  crypto_pwhash_scryptsalsa208sha256(k, 32, pw, 8, nonce, 524288, 16777216);  // expect: scrypt | password hash | derive-key |
  crypto_pwhash_argon2id(k, 32, pw, 8, nonce, 2, 67108864, crypto_pwhash_argon2id_ALG_ARGON2ID13);  // expect: Argon2id | password hash |  |, Argon2id | password hash | derive-key |
  crypto_pwhash(k, 32, pw, 8, nonce, 2, 67108864, crypto_pwhash_alg_argon2i13());  // expect: Argon2i | password hash | derive-key |, Argon2i | password hash | inspect |
  crypto_kdf_derive_from_key(k, 32, 1, "context_", sk);  // expect: BLAKE2b | MAC | derive-key |
  crypto_stream_salsa208_xor(c, m, n, nonce, k);  // expect: Salsa20-256-8 | stream cipher | decrypt or encrypt | 256
  randombytes_buf_deterministic(k, 32, sk);  // expect: ChaCha20 | stream cipher | generate-random | 256
  sodium_bin2hex(str, 65, k, 32);  // expect:  | library |  |
}
