#include <openssl/aes.h>
#include <openssl/blowfish.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#define KEY_BITS 2048

void f(RSA *r, BIGNUM *e, EVP_MD_CTX *ctx, EVP_CIPHER_CTX *cctx, EVP_PKEY_CTX *pctx, SSL_CTX *s, X509 *x, EVP_PKEY *k, const char *name, int n, const unsigned char *in, unsigned char *out, AES_KEY *key, BF_KEY *bf) {  // expect: | AEAD or block cipher or stream cipher | |, AES | block cipher | |, Blowfish | block cipher | |, TLS | protocol | |, | certificate | |, | hash | |, | key | |, | key | |, RSA | key | |, | library | |
  EVP_get_cipherbyname("des-ede3-cbc");  // expect: 3DES-3KEY-CBC | block cipher | | 112
  EVP_get_cipherbyname("DES-EDE3-CBC");  // expect: 3DES-3KEY-CBC | block cipher | | 112
  EVP_get_cipherbyname("aes-128-gcm");  // expect: AES-128-GCM | AEAD | | 128
  EVP_get_cipherbyname(name);  // expect: | AEAD or block cipher or key wrap or stream cipher | |
  EVP_get_cipherbyname("no-such-cipher");  // expect: | AEAD or block cipher or key wrap or stream cipher | |
  EVP_CIPHER_fetch(NULL, "AES-256-GCM", NULL);  // expect: AES-256-GCM | AEAD | | 256
  EVP_CIPHER_fetch(NULL, "id-aes128-wrap", NULL);  // expect: AES-128-KW | key wrap | | 128
  EVP_get_digestbyname("sha256");  // expect: SHA-256 | hash | |
  EVP_MD_fetch(NULL, "SHA2-256", NULL);  // expect: SHA-256 | hash | |
  EVP_MD_fetch(NULL, "SHAKE128", NULL);  // expect: SHAKE128 | XOF | |
  EVP_MAC_fetch(NULL, "HMAC", NULL);  // expect: HMAC | MAC | |
  EVP_KDF_fetch(NULL, "HKDF", NULL);  // expect: HKDF | KDF | |
  EVP_SIGNATURE_fetch(NULL, "RSA-SHA1", NULL);  // expect: RSASSA-PKCS1-SHA-1 | signature | |
  EVP_PKEY_CTX_new_from_name(NULL, "ED25519", NULL);  // expect: Ed25519 | key | | 128
  EVP_PKEY_CTX_set_group_name(pctx, "P-256");  // expect: P-256 | domain parameters | configure | 128
  EVP_PKEY_CTX_set_group_name(pctx, "ffdhe2048");  // expect: ffdhe2048 | domain parameters | configure | 112
  EVP_EC_gen("secp384r1");  // expect: EC-P-384 | key agreement or signature | generate-key | 192
  RSA_generate_key_ex(r, 1024, e, NULL);  // expect: RSA-1024 | KEM or public-key encryption or signature | generate-key | 80
  RSA_generate_key_ex(r, KEY_BITS, e, NULL);  // expect: RSA-2048 | KEM or public-key encryption or signature | generate-key | 112
  RSA_generate_key_ex(r, n, e, NULL);  // expect: RSA | KEM or public-key encryption or signature | generate-key |
  EVP_PKEY_CTX_set_rsa_keygen_bits(pctx, 3072);  // expect: RSA-3072 | KEM or public-key encryption or signature | configure | 128
  EC_KEY_new_by_curve_name(NID_secp384r1);  // expect: EC-P-384 | key agreement or signature | | 192, P-384 | domain parameters | | 192
  EVP_DigestInit_ex(ctx, EVP_md5(), NULL);  // expect: MD5 | hash | |, MD5 | hash | hash |
  const EVP_MD *md = EVP_sha1();  // expect: SHA-1 | hash | |, | hash | |
  EVP_DigestSignInit(ctx, NULL, md, NULL, NULL);  // expect: | signature | sign |
  X509_sign(x, k, EVP_sha1());  // expect: SHA-1 | hash | |, | certificate | sign |
  EVP_EncryptInit_ex(cctx, EVP_get_cipherbyname("aes-128-cbc"), NULL, NULL, NULL);  // expect: AES-128-CBC | block cipher | | 128, AES-128-CBC | block cipher | encrypt | 128
  EVP_CipherInit_ex(cctx, EVP_aes_256_gcm(), NULL, NULL, NULL, 0);  // expect: AES-256-GCM | AEAD | | 256, AES-256-GCM | AEAD | decrypt | 256
  EVP_CIPHER_CTX_set_padding(cctx, 0);  // expect: | AEAD or block cipher or stream cipher | configure |
  SSL_CTX_set_min_proto_version(s, TLS1_VERSION);  // expect: TLS 1.0 | protocol | |, TLS 1.0 | protocol | configure |
  SSL_CTX_new(TLSv1_method());  // expect: TLS 1.0 | protocol | configure |, TLS 1.0 | protocol | configure |
  RSA_public_encrypt(n, in, out, r, RSA_PKCS1_PADDING);  // expect: RSAES-PKCS1 | public-key encryption | encrypt |, | library | |
  RSA_public_encrypt(n, in, out, r, RSA_PKCS1_OAEP_PADDING);  // expect: RSAES-OAEP | public-key encryption | encrypt |, | library | |
  RSA_public_encrypt(n, in, out, r, n);  // expect: | public-key encryption | encrypt |
  RSA_private_decrypt(n, in, out, r, n);  // expect: | public-key encryption | decrypt |
  EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING);  // expect: RSA | KEM or public-key encryption or signature | configure |, | library | |
  AES_set_encrypt_key(in, 128, key);  // expect: AES-128 | block cipher | | 128
  AES_ecb_encrypt(in, out, key, AES_ENCRYPT);  // expect: AES-ECB | block cipher | encrypt |, | library | |
  AES_ecb_encrypt(in, out, key, 0);  // expect: AES-ECB | block cipher | decrypt |
  BF_set_key(bf, 16, in);  // expect: Blowfish-128 | block cipher | | 128
  SSL_CTX_set1_groups_list(s, "X25519:P-256:ffdhe2048");  // expect: ECDH-P-256 | key agreement | | 128, FFDH-ffdhe2048 | key agreement | | 112, X25519 | key agreement | | 128
  SSL_CTX_set1_groups_list(s, "X25519:?P-256");  // expect: TLS | protocol | configure |
  SSL_CTX_set_ciphersuites(s, "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256");  // expect: AES-256-GCM | AEAD | | 256, ChaCha20-Poly1305 | AEAD | | 256, HKDF-SHA-256 | KDF | |, HKDF-SHA-384 | KDF | |
  SSL_CTX_set_ciphersuites(s, "tls_aes_256_gcm_sha384");  // expect: TLS 1.3 | protocol | configure |
  SSL_CTX_set_cipher_list(s, "HIGH:!aNULL");  // expect: TLS | protocol | configure |
}
