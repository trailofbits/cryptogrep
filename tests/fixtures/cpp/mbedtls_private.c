// Mbed TLS 4.x made these headers private; they are not covered.
#include "mbedtls/private/aes.h"
#include "mbedtls/private/sha256.h"

void private_headers(mbedtls_aes_context *aes, const unsigned char *in, unsigned char *out) {
  mbedtls_aes_setkey_enc(aes, in, 128);
  mbedtls_aes_crypt_ecb(aes, MBEDTLS_AES_ENCRYPT, in, out);
  mbedtls_sha256(in, 16, out, 0);
}
