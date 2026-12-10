#include <sodium.h>

void seal(unsigned char *c, const unsigned char *m, unsigned long long n) {
  unsigned char key[32], nonce[24];
  sodium_init();  // expect: library/libsodium
  randombytes_buf(nonce, sizeof nonce);  // expect: library/libsodium
  crypto_secretbox_easy(c, m, n, nonce, key);  // expect: algorithm/symmetric/AuthenticatedEncryption
}
