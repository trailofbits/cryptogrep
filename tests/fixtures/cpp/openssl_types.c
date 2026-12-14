#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

int load(BIO *bio, const unsigned char *der, long len) {  // expect: | library | |
  EVP_PKEY *k = NULL;  // expect: | key | |
  X509 *cert = PEM_read_bio_X509(bio, NULL, NULL, NULL);  // expect: | certificate | |, | certificate | parse |
  STACK_OF(X509) *chain = sk_X509_new_null();  // expect: | library | |, | certificate | |, | library | |
  RSA *rsa = d2i_RSAPrivateKey(NULL, &der, len);  // expect: RSA | key | |, RSA | private key | parse |
  k = (EVP_PKEY *)NULL;  // expect: | key | |
  return (int)sizeof(X509 *) + (rsa != NULL) + (chain != NULL) + (cert != NULL) + (k != NULL);  // expect: | certificate | |
}
