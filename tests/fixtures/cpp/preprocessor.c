#include <openssl/evp.h>
#include "mbedtls/ssl.h"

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

// Constants in #if branches that split a statement are found in every branch.
int versions(int v) {
  mbedtls_ssl_protocol_version ver_min =  // expect: TLS | protocol |  |
#ifdef A
    MBEDTLS_SSL_VERSION_TLS1_2  // expect: TLS 1.2 | protocol |  |
#else
    MBEDTLS_SSL_VERSION_TLS1_3  // expect: TLS 1.3 | protocol |  |
#endif
    ;
  switch (v) {
  case 1:
#ifdef B
    ver_min = MBEDTLS_SSL_VERSION_TLS1_2;  // expect: TLS 1.2 | protocol |  |
    break;
#endif
  default:
    return 0;
  }
  return ver_min;
}

void nested(mbedtls_ssl_config *conf) {  // expect: TLS | protocol | configure |
  mbedtls_ssl_conf_min_tls_version(conf,  // expect: TLS 1.2 | protocol | configure |, TLS 1.3 | protocol | configure |
#ifdef A
    MBEDTLS_SSL_VERSION_TLS1_2  // expect: TLS 1.2 | protocol |  |
#else
    MBEDTLS_SSL_VERSION_TLS1_3  // expect: TLS 1.3 | protocol |  |
#endif
  );
  int v =
#ifdef B
#ifdef C
    MBEDTLS_SSL_VERSION_TLS1_2  // expect: TLS 1.2 | protocol |  |
#else
    MBEDTLS_SSL_VERSION_TLS1_3  // expect: TLS 1.3 | protocol |  |
#endif
#else
    0
#endif
    ;
  (void)v;
}

/* A directive in a comment is no directive:
#if 0
*/
int commented(void) {
  mbedtls_ssl_protocol_version v =  // expect: TLS | protocol |  |
#ifdef A
    MBEDTLS_SSL_VERSION_TLS1_2  // expect: TLS 1.2 | protocol |  |
#else
    MBEDTLS_SSL_VERSION_TLS1_3  // expect: TLS 1.3 | protocol |  |
#endif
    ;
  return v;
}

// A value split by #if gives one finding per branch; a variable assigned in
// separate branches is unknown.
void by_variable(mbedtls_ssl_config *conf) {  // expect: TLS | protocol | configure |
  mbedtls_ssl_protocol_version v =  // expect: TLS | protocol |  |
#ifdef A
    MBEDTLS_SSL_VERSION_TLS1_2  // expect: TLS 1.2 | protocol |  |
#else
    MBEDTLS_SSL_VERSION_TLS1_3  // expect: TLS 1.3 | protocol |  |
#endif
    ;
  mbedtls_ssl_conf_max_tls_version(conf, v);  // expect: TLS 1.2 | protocol | configure |, TLS 1.3 | protocol | configure |
  mbedtls_ssl_protocol_version w;  // expect: TLS | protocol |  |
#ifdef A
  w = MBEDTLS_SSL_VERSION_TLS1_2;  // expect: TLS 1.2 | protocol |  |
#else
  w = MBEDTLS_SSL_VERSION_TLS1_3;  // expect: TLS 1.3 | protocol |  |
#endif
  mbedtls_ssl_conf_min_tls_version(conf, w);  // expect: TLS | protocol | configure |
}
