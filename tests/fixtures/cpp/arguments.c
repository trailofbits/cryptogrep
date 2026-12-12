#include <openssl/aes.h>
#include <openssl/blowfish.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#define KEY_BITS 2048

void f(RSA *r, BIGNUM *e, EVP_MD_CTX *ctx, EVP_CIPHER_CTX *cctx, EVP_PKEY_CTX *pctx, SSL_CTX *s, X509 *x, EVP_PKEY *k, const char *name, int n, const unsigned char *in, unsigned char *out, AES_KEY *key, BF_KEY *bf) {  // expect: | |, AES | |, Blowfish | |, TLS | |, certificate | |, hash | |, key | |, key | |, key (RSA) | |, library | |
  EVP_get_cipherbyname("des-ede3-cbc");  // expect: 3DES-3KEY-CBC | | 112
  EVP_get_cipherbyname("DES-EDE3-CBC");  // expect: 3DES-3KEY-CBC | | 112
  EVP_get_cipherbyname("aes-128-gcm");  // expect: AES-128-GCM | | 128
  EVP_get_cipherbyname(name);  // expect: | |
  EVP_get_cipherbyname("no-such-cipher");  // expect: | |
  EVP_CIPHER_fetch(NULL, "AES-256-GCM", NULL);  // expect: AES-256-GCM | | 256
  EVP_CIPHER_fetch(NULL, "id-aes128-wrap", NULL);  // expect: AES-128-KW | | 128
  EVP_get_digestbyname("sha256");  // expect: SHA-256 | |
  EVP_MD_fetch(NULL, "SHA2-256", NULL);  // expect: SHA-256 | |
  EVP_MD_fetch(NULL, "SHAKE128", NULL);  // expect: SHAKE128 | |
  EVP_MAC_fetch(NULL, "HMAC", NULL);  // expect: HMAC | |
  EVP_KDF_fetch(NULL, "HKDF", NULL);  // expect: HKDF | |
  EVP_SIGNATURE_fetch(NULL, "RSA-SHA1", NULL);  // expect: RSASSA-PKCS1-SHA-1 | |
  EVP_PKEY_CTX_new_from_name(NULL, "ED25519", NULL);  // expect: key (Ed25519) | | 128
  EVP_PKEY_CTX_set_group_name(pctx, "P-256");  // expect: domain parameters (P-256) | configure | 128
  EVP_PKEY_CTX_set_group_name(pctx, "ffdhe2048");  // expect: domain parameters (ffdhe2048) | configure | 112
  EVP_EC_gen("secp384r1");  // expect: EC-P-384 | generate-key | 192
  RSA_generate_key_ex(r, 1024, e, NULL);  // expect: RSA-1024 | generate-key | 80
  RSA_generate_key_ex(r, KEY_BITS, e, NULL);  // expect: RSA-2048 | generate-key | 112
  RSA_generate_key_ex(r, n, e, NULL);  // expect: RSA | generate-key |
  EVP_PKEY_CTX_set_rsa_keygen_bits(pctx, 3072);  // expect: RSA-3072 | configure | 128
  EC_KEY_new_by_curve_name(NID_secp384r1);  // expect: EC-P-384 | | 192, domain parameters (P-384) | | 192
  EVP_DigestInit_ex(ctx, EVP_md5(), NULL);  // expect: MD5 | |, MD5 | hash |
  const EVP_MD *md = EVP_sha1();  // expect: SHA-1 | |, hash | |
  EVP_DigestSignInit(ctx, NULL, md, NULL, NULL);  // expect: signature | sign |
  X509_sign(x, k, EVP_sha1());  // expect: SHA-1 | |, certificate | sign |
  EVP_EncryptInit_ex(cctx, EVP_get_cipherbyname("aes-128-cbc"), NULL, NULL, NULL);  // expect: AES-128-CBC | | 128, AES-128-CBC | encrypt | 128
  EVP_CipherInit_ex(cctx, EVP_aes_256_gcm(), NULL, NULL, NULL, 0);  // expect: AES-256-GCM | | 256, AES-256-GCM | decrypt | 256
  EVP_CIPHER_CTX_set_padding(cctx, 0);  // expect: | configure |
  SSL_CTX_set_min_proto_version(s, TLS1_VERSION);  // expect: TLS 1.0 | |, TLS 1.0 | configure |
  SSL_CTX_new(TLSv1_method());  // expect: TLS 1.0 | configure |, TLS 1.0 | configure |
  RSA_public_encrypt(n, in, out, r, RSA_PKCS1_PADDING);  // expect: RSAES-PKCS1 | encrypt |, library | |
  RSA_public_encrypt(n, in, out, r, RSA_PKCS1_OAEP_PADDING);  // expect: RSAES-OAEP | encrypt |, library | |
  EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING);  // expect: RSA | configure |, library | |
  AES_set_encrypt_key(in, 128, key);  // expect: AES-128 | | 128
  AES_ecb_encrypt(in, out, key, AES_ENCRYPT);  // expect: AES-ECB | encrypt |, library | |
  AES_ecb_encrypt(in, out, key, 0);  // expect: AES-ECB | decrypt |
  BF_set_key(bf, 16, in);  // expect: Blowfish-128 | | 128
  SSL_CTX_set1_groups_list(s, "X25519:P-256:ffdhe2048");  // expect: ECDH-P-256 | | 128, FFDH-ffdhe2048 | | 112, X25519 | | 128
  SSL_CTX_set1_groups_list(s, "X25519:?P-256");  // expect: TLS | configure |
  SSL_CTX_set_ciphersuites(s, "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256");  // expect: AES-256-GCM | | 256, ChaCha20-Poly1305 | | 256, HKDF-SHA-256 | |, HKDF-SHA-384 | |
  SSL_CTX_set_ciphersuites(s, "tls_aes_256_gcm_sha384");  // expect: TLS 1.3 | configure |
  SSL_CTX_set_cipher_list(s, "HIGH:!aNULL");  // expect: TLS | configure |
}
