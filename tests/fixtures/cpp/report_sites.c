#include <openssl/types.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>

void inspect(EVP_PKEY *pubkey) {  // expect: | key | |
  DSA *dsa = EVP_PKEY_get0_DSA(pubkey);  // expect: DSA | key | |, DSA | key | |
}

void debug_version(int version) {
  switch(version) {
  case SSL3_VERSION:  // expect: SSL 3.0 | protocol | |
    break;
  }
}

void configure(SSL_CTX *ctx) {  // expect: TLS | protocol | |
  SSL_CTX_set_min_proto_version(ctx, SSL3_VERSION);  // expect: SSL 3.0 | protocol | configure |, SSL 3.0 | protocol | |
}

#include <wincrypt.h>

unsigned long mock_cipher(void) {
  return CALG_AES_256;  // expect: AES-256 | block cipher | | 256
}
