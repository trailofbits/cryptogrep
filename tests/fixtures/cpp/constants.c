#include <openssl/aes.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pkcs12.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>

int constants(const EVP_CIPHER *c) {  // expect: | |
  int hash = NID_sha1;  // expect: SHA-1 | |
  int curve = NID_X9_62_prime256v1;  // expect: domain parameters (P-256) | | 128
  int group = NID_ffdhe2048;  // expect: domain parameters (ffdhe2048) | | 112
  int signature = NID_ecdsa_with_SHA256;  // expect: ECDSA-SHA-256 | |
  int key = NID_rsaEncryption;  // expect: RSA | |
  int cipher = NID_aes_256_gcm;  // expect: AES-256-GCM | | 256
  int pbe = NID_pbe_WithSHA1And40BitRC2_CBC;  // expect: PKCS12-KDF-SHA-1 | |, RC2-CBC | |
  int version = TLS1_VERSION;  // expect: TLS 1.0 | |
  int dtls = DTLS1_2_VERSION;  // expect: DTLS 1.2 | |
  int type = EVP_PKEY_ED25519;  // expect: Ed25519 | | 128
  int padding = RSA_PKCS1_PADDING;  // expect: library | |
  int direction = AES_ENCRYPT;  // expect: library | |
  return EVP_CIPHER_get_mode(c) == EVP_CIPH_GCM_MODE;  // expect: | inspect |, library | |
}

void transfers(SSL_CTX *s) {  // expect: TLS | |
  EVP_get_digestbynid(NID_md5);  // expect: MD5 | |, MD5 | |
  EC_KEY_new_by_curve_name(NID_secp384r1);  // expect: EC-P-384 | | 192, domain parameters (P-384) | | 192
  EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);  // expect: key (Ed25519) | | 128, Ed25519 | | 128
  SSL_CTX_set_min_proto_version(s, TLS1_VERSION);  // expect: TLS 1.0 | configure |, TLS 1.0 | |
}
