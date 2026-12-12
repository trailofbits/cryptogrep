#include <openssl/evp.h>

int seal(unsigned char *key) {
  EVP_CIPHER_CTX *new = EVP_CIPHER_CTX_new();  // expect: | AEAD or block cipher or stream cipher | |, | AEAD or block cipher or stream cipher | |
  EVP_EncryptInit_ex(new, EVP_aes_256_gcm(), NULL, key, NULL);  // expect: AES-256-GCM | AEAD | | 256, AES-256-GCM | AEAD or block cipher or stream cipher | encrypt | 256
  return 0;
}
