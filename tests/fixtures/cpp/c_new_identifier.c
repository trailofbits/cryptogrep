#include <openssl/evp.h>

int seal(unsigned char *key) {
  EVP_CIPHER_CTX *new = EVP_CIPHER_CTX_new();  // expect: unclassified | |, | |
  EVP_EncryptInit_ex(new, EVP_aes_256_gcm(), NULL, key, NULL);  // expect: | encrypt |, AES-256-GCM | | 256
  return 0;
}
