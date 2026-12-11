#include <stdlib.h>
#include <openssl/evp.h>
#include "openssl/rand.h"

int encrypt(unsigned char *key, unsigned char *iv) {
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();  // expect: unclassified | |, | |
  EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv);  // expect: | encrypt |, AES-256-GCM | | 256
  RAND_bytes(iv, 12);  // expect: rng | generate-random |
  ::RAND_bytes(iv, 12);  // expect: rng | generate-random |
  free(ctx);
  return 0;
}
