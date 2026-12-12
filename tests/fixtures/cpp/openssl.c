#include <stdlib.h>
#include <openssl/evp.h>
#include "openssl/rand.h"

int encrypt(unsigned char *key, unsigned char *iv) {
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();  // expect: | AEAD or block cipher or stream cipher | |, | AEAD or block cipher or stream cipher | |
  EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv);  // expect: AES-256-GCM | AEAD | | 256, AES-256-GCM | AEAD or block cipher or stream cipher | encrypt | 256
  RAND_bytes(iv, 12);  // expect: | RNG | generate-random |
  ::RAND_bytes(iv, 12);  // expect: | RNG | generate-random |
  free(ctx);
  return 0;
}
