#include <openssl/evp.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>

#define DIGEST(d, n, o) SHA256(d, n, o)  // expect: SHA-256 | hash | hash |

#ifdef SSL_CTX_set_ecdh_auto
#endif

int digest_size(const EVP_MD *md, unsigned char *p) {  // expect: | hash | |
  EVP_MD_CTX *c = EVP_MD_CTX_create();  // expect: | hash | |, | hash | |
  SSL_library_init();  // expect: | library | |
  OPENSSL_free(p);  // expect: | library | |
  EVP_MD_CTX_destroy(c);  // expect: | hash | |
  return EVP_MD_size(md);  // expect: | hash | inspect |
}
