#include "mbedtls/ssl.h"
#include "mbedtls/ssl_ticket.h"
#include "mbedtls/x509_crt.h"
#include "mbedtls/x509_csr.h"
#include "mbedtls/pem.h"
#include "mbedtls/pkcs7.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/constant_time.h"
#include "mbedtls/base64.h"

void tls(mbedtls_ssl_context *ssl, mbedtls_ssl_config *conf, mbedtls_x509_crt *ca,  // expect:  | certificate |  | , TLS | protocol |  | , TLS | protocol | configure |
         mbedtls_ssl_ticket_context *tk, unsigned char *buf, size_t n) {  // expect: TLS | protocol |  |
  mbedtls_ssl_init(ssl);  // expect:  | library |  |
  mbedtls_ssl_config_defaults(conf, 0, 0, 0);  // expect: TLS | protocol | configure |
  mbedtls_ssl_conf_min_version(conf, MBEDTLS_SSL_MAJOR_VERSION_3, MBEDTLS_SSL_MINOR_VERSION_1);  // expect: TLS 1.0 | protocol |  | , TLS 1.0 | protocol | configure | , TLS | protocol |  |
  mbedtls_ssl_conf_max_version(conf, 3, 3);  // expect: TLS 1.2 | protocol | configure |
  mbedtls_ssl_conf_min_tls_version(conf, MBEDTLS_SSL_VERSION_TLS1_2);  // expect: TLS 1.2 | protocol |  | , TLS 1.2 | protocol | configure |
  mbedtls_ssl_conf_authmode(conf, MBEDTLS_SSL_VERIFY_NONE);  // expect:  | library |  | , TLS | protocol | validate |
  mbedtls_ssl_conf_authmode(conf, MBEDTLS_SSL_VERIFY_OPTIONAL);  // expect:  | library |  | , TLS | protocol | validate |
  mbedtls_ssl_set_hs_authmode(ssl, MBEDTLS_SSL_VERIFY_REQUIRED);  // expect:  | library |  | , TLS | protocol | validate |
  mbedtls_ssl_set_hs_authmode(ssl, MBEDTLS_SSL_VERIFY_UNSET);  // expect:  | library |  | , TLS | protocol |  |
  mbedtls_ssl_conf_arc4_support(conf, 1);  // expect: RC4 | stream cipher | configure |
  mbedtls_ssl_conf_ca_chain(conf, ca, NULL);  // expect:  | certificate | configure |
  mbedtls_ssl_ticket_setup(tk, NULL, NULL, MBEDTLS_CIPHER_AES_256_GCM, 86400);  // expect: AES-256-GCM | AEAD |  | 256, AES-256-GCM | AEAD | configure | 256
  mbedtls_ssl_setup(ssl, conf);  // expect:  | library |  |
  mbedtls_ssl_set_hostname(ssl, "example.com");  // expect: TLS | protocol | configure |
  mbedtls_ssl_handshake(ssl);  // expect: TLS | protocol |  |
  mbedtls_ssl_write(ssl, buf, n);  // expect: TLS | protocol |  |
  mbedtls_ssl_get_version(ssl);  // expect: TLS | protocol | inspect |
  mbedtls_ssl_export_keying_material(ssl, buf, n, "label", NULL, 0, 0);  // expect: TLS | protocol | derive-key |
  mbedtls_ssl_free(ssl);  // expect:  | utility | zeroize |
}

void x509(mbedtls_x509_crt *crt, mbedtls_x509write_csr *req, mbedtls_pkcs7 *p7,  // expect:  | CSR |  | ,  | certificate |  | , CMS | protocol |  |
          const unsigned char *in, size_t n, unsigned char *out, uint32_t *flags) {
  mbedtls_x509_crt_parse(crt, in, n);  // expect:  | certificate | parse |
  mbedtls_x509_crt_parse_der(crt, in, n);  // expect:  | certificate | parse |
  mbedtls_x509_crt_verify(crt, crt, NULL, NULL, flags, NULL, NULL);  // expect:  | certificate | validate |
  mbedtls_x509write_csr_set_md_alg(req, MBEDTLS_MD_SHA1);  // expect:  | CSR | configure | , SHA-1 | hash |  |
  mbedtls_x509write_csr_pem(req, out, n, NULL, NULL);  // expect:  | CSR | serialize or sign |
  mbedtls_pkcs7_parse_der(p7, in, n);  // expect: CMS | protocol | parse |
  mbedtls_pem_read_buffer(NULL, "-----BEGIN", "-----END", in, NULL, 0, &n);  // expect:  | block cipher | decrypt |
  mbedtls_base64_encode(out, n, &n, in, n);  // expect:  | library |  |
  mbedtls_ct_memcmp(in, out, n);  // expect:  | utility | compare |
  mbedtls_platform_zeroize(out, n);  // expect:  | utility | zeroize |
  mbedtls_x509_crt_free(crt);  // expect:  | utility | zeroize |
}

void versions(mbedtls_ssl_config *conf) {  // expect: TLS | protocol | configure |
  mbedtls_ssl_conf_min_tls_version(conf, 0x0303);  // expect: TLS 1.2 | protocol | configure |
  mbedtls_ssl_conf_max_tls_version(conf, 772);  // expect: TLS 1.3 | protocol | configure |
  mbedtls_ssl_conf_max_tls_version(conf, 3);  // expect: TLS | protocol | configure |
}
