#include "../include/app/crypto.h"

void app_hash(const unsigned char *data, unsigned long len) {
  unsigned char digest[32];
  SHA256(data, len, digest);  // expect: SHA-256 | hash | hash |
}
