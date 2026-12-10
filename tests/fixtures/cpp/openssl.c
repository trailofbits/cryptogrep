#include <stdlib.h>
#include <openssl/evp.h>
#include "openssl/rand.h"

int encrypt(unsigned char *key, unsigned char *iv) {
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();  // expect: generic/Crypto
  EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv);  // expect: generic/Crypto, algorithm/symmetric/block-cipher/AES
  RAND_bytes(iv, 12);  // expect: library/OpenSSL
  ::RAND_bytes(iv, 12);  // expect: library/OpenSSL
  free(ctx);
  return 0;
}
