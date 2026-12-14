#include <sodium.h>

void seal(unsigned char *c, const unsigned char *m, unsigned long long n) {
  unsigned char key[32], nonce[24];
  sodium_init();  // expect: | library | |
  randombytes_buf(nonce, sizeof nonce);  // expect: OS-RNG | RNG | generate-random |
  crypto_secretbox_easy(c, m, n, nonce, key);  // expect: XSalsa20-Poly1305 | AEAD | encrypt | 256
}
