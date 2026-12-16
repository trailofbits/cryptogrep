// Names that Mbed TLS 3.6 and 4.x have and 2.28 does not.
#include "mbedtls/ssl.h"
#include "mbedtls/pk.h"
#include "mbedtls/lms.h"

void v4(mbedtls_ssl_config *conf, mbedtls_svc_key_id_t key, mbedtls_pk_context *pk,  // expect: TLS | protocol | configure |,  | key |  |,  | key |  |
        const mbedtls_lms_public_t *lms, const unsigned char *in, size_t n) {  // expect: LMS-SHA-256 | public key |  |
  mbedtls_ssl_conf_min_tls_version(conf, MBEDTLS_SSL_VERSION_TLS1_2);  // expect: TLS 1.2 | protocol | configure |, TLS 1.2 | protocol |  |
  mbedtls_pk_copy_from_psa(key, pk);  // expect:  | key |  |
  mbedtls_lms_verify(lms, in, n, in, n);  // expect: LMS-SHA-256 | signature | verify |
}
