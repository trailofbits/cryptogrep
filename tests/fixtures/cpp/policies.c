#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/md5.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>

void uses(RSA *r, BIGNUM *e, const unsigned char *d, unsigned char *out) {  // expect: RSA | key | |, | library | |
  MD5(d, 16, out);  // expect: MD5 | hash | hash |
  EVP_des_ede3_cbc();  // expect: 3DES-3KEY-CBC | block cipher | | 112
  RSA_generate_key_ex(r, 1024, e, NULL);  // expect: RSA-1024 | KEM or public-key encryption or signature | generate-key | 80
  EVP_aes_128_ecb();  // expect: AES-128-ECB | block cipher | | 128
  SSLv3_method();  // expect: SSL 3.0 | protocol | configure |
  EC_GROUP_new_by_curve_name(NID_secp224r1);  // expect: P-224 | domain parameters | | 112, P-224 | domain parameters | | 112
  EVP_sha256();  // expect: SHA-256 | hash | |
}
