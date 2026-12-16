// C++ overloads a name, so a function that the file defines hides the
// library's function only when it has C linkage.
#include <openssl/sha.h>
#include <openssl/rand.h>
#include <string>

static std::string SHA256(const std::string &s) { return s; }

void overload(const unsigned char *d, size_t n, unsigned char *out) {
  SHA256(d, n, out);  // expect: SHA-256 | hash | hash |
}

extern "C" int RAND_bytes(unsigned char *buf, int num) {
  (void)buf;
  return num;
}

void c_linkage(unsigned char *buf) {
  RAND_bytes(buf, 16);
}

extern "C" {
int RAND_status(void) { return 1; }
}

void c_block(void) {
  RAND_status();
}
