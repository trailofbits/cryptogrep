#include <openssl/evp.h>

void make(void) {
#if OPENSSL_VERSION_NUMBER < 0x10100000L
  EVP_MD_CTX *c = EVP_MD_CTX_create();  // expect: | hash | |, | hash | |
#else
  EVP_MD_CTX *c = EVP_MD_CTX_new();  // expect: | hash | |, | hash | |
#endif
  (void)c;
}

void split(int a, int b) {
#ifdef X
  if (a) {
#else
  if (b) {
#endif
    EVP_sha256();  // expect: SHA-256 | hash | |
  }
}
