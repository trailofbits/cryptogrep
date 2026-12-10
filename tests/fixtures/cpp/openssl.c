#include <stdlib.h>
#include <openssl/evp.h>
#include "openssl/rand.h"

int encrypt(unsigned char *key, unsigned char *iv) {
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();  // expect: unknown | | unknown
  EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv);  // expect: unknown | encrypt | unknown, AES-256-GCM | | 256
  RAND_bytes(iv, 12);  // expect: rng | generate-random |
  ::RAND_bytes(iv, 12);  // expect: rng | generate-random |
  free(ctx);
  return 0;
}
