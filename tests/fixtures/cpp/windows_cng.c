#include <windows.h>
#include <bcrypt.h>
#include <ncrypt.h>

void pages(void *alg, void *a, void *h, void *key, void *priv, void *pub, void *secret,
           void *hash, void *prf, void *prov, void *nkey, PUCHAR in, PUCHAR out, PUCHAR sig,
           PUCHAR pw, PUCHAR salt, ULONG n, ULONG len, ULONG type) {
  BCryptDeriveKeyCapi(hash, alg, out, 32, 0);  // expect: CAPI-KDF | KDF | derive-key |
  BCryptOpenAlgorithmProvider(&alg, L"FIPS186DSARNG", NULL, 0);  // expect: FIPS186-RNG | RNG |  |
  BCryptOpenAlgorithmProvider(&alg, BCRYPT_COMPOSITE_MLKEM_ALGORITHM, NULL, 0);  // expect: Composite-ML-KEM | KEM |  |, Composite-ML-KEM | KEM |  |
  BCryptDeriveKey(secret, BCRYPT_KDF_HASH, NULL, out, 32, &len, 0);  // expect:  | KDF |  |,  | KDF | derive-key |
  BCryptOpenAlgorithmProvider(&alg, L"aes", NULL, 0);  // expect:  |  |  |
  BCryptEncrypt(key, in, n, NULL, NULL, 0, out, n, &len, 0);  // expect:  |  | encrypt |
  BCryptHashData(hash, in, n, 0);  // expect:  |  | hash |
  BCryptGenRandom(NULL, out, n, BCRYPT_USE_SYSTEM_PREFERRED_RNG);  // expect:  | RNG |  |,  | RNG | generate-random |
  NCryptOpenStorageProvider(&prov, MS_KEY_STORAGE_PROVIDER, 0);  // expect:  | key storage |  |,  | library |  |
  BCryptDeriveKey(secret, BCRYPT_KDF_TLS_PRF, NULL, out, 48, &len, 0);  // expect: TLS-PRF | KDF |  |, TLS-PRF | KDF | derive-key |
  BCryptHash(BCRYPT_SHA256_ALG_HANDLE, NULL, 0, in, n, out, 32);  // expect:  |  | hash |, SHA-256 | hash |  |
  NCryptSignHash(nkey, NULL, in, 32, sig, n, &len, NCRYPT_PAD_PSS_FLAG);  // expect:  | library |  |,  | signature | sign |
  LPCWSTR set = BCRYPT_MLKEM_PARAMETER_SET_768;  // expect: ML-KEM-768 | KEM |  | 192
  LPCWSTR group = NCRYPT_ECDSA_ALGORITHM_GROUP;  // expect: ECDSA | signature |  |
  BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA1_ALGORITHM, NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG);  // expect: HMAC | MAC |  |, SHA-1 | hash |  |, SHA-1 | hash |  |
  BCryptGenerateKeyPair(alg, &key, 1024, 0);  // expect:  | key pair | generate-key |
  BCryptGenerateKeyPair(alg, &key, 0, 0);  // expect:  | key pair | generate-key |
  BCryptGenerateSymmetricKey(alg, &key, NULL, 0, in, 16, 0);  // expect:  | secret key | parse |
  BCRYPT_PKCS11_RSA_AES_WRAP_BLOB b;  // expect: AES-KWP or RSAES-OAEP | key | unwrap-key |
  NCryptCreatePersistedKey(prov, &nkey, NCRYPT_KEY_STORAGE_ALGORITHM, NULL, 0, 0);  // expect:  |  | generate-key |,  | key storage |  |
  NCryptCreateClaim(nkey, NULL, type, NULL, out, n, &len, 0);  // expect:  | signature | sign |
  BCryptOpenAlgorithmProvider(&a, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0);  // expect: ECDSA-P-256 | signature |  | 128, ECDSA-P-256 | signature |  | 128
  BCryptOpenAlgorithmProvider(&a, L"3DES_112", NULL, 0);  // expect: 3DES-2KEY | block cipher |  | 80
  BCryptOpenAlgorithmProvider(&a, L"RSA", NULL, 0);  // expect: RSA |  |  |
  BCryptSetProperty(a, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_ECB, 0, 0);  // expect:  |  | configure |,  | block cipher |  |
  BCryptSetProperty(h, BCRYPT_ECC_CURVE_NAME, (PUCHAR)BCRYPT_ECC_CURVE_SECP160K1, 0, 0);  // expect:  |  | configure |,  | library |  |, secp160k1 | domain parameters |  | 80
  BCryptSignHash(key, NULL, in, 32, sig, n, &len, BCRYPT_PAD_PKCS1);  // expect:  | library |  |,  | signature | sign |
  BCryptEncrypt(key, in, n, NULL, NULL, 0, out, n, &len, BCRYPT_PAD_NONE);  // expect:  |  | encrypt |,  | library |  |
  BCryptDeriveKey(secret, L"TLS_PRF", NULL, out, 48, &len, 0);  // expect: TLS-PRF | KDF | derive-key |
  BCryptDeriveKeyPBKDF2(prf, pw, n, salt, 16, 10000, out, 32, 0);  // expect: PBKDF2 | password hash | derive-key |
  NCryptCreatePersistedKey(prov, &nkey, BCRYPT_ECDH_P384_ALGORITHM, NULL, 0, 0);  // expect: ECDH-P-384 | key agreement |  | 192, ECDH-P-384 | key agreement | generate-key | 192
  BCRYPT_RSAKEY_BLOB *blob;  // expect: RSA | key |  |
  BCRYPT_PKCS1_PADDING_INFO info = {BCRYPT_SHA256_ALGORITHM};  // expect: RSASSA-PKCS1 | signature |  |, SHA-256 | hash |  |
  BCryptSecretAgreement(priv, pub, &secret, 0);  // expect:  | key agreement | derive-key |
  BCryptFinalizeKeyPair(key, 0);  // expect:  | key pair | generate-key |
  LPCWSTR cbc = BCRYPT_CHAIN_MODE_CBC;  // expect:  | block cipher |  |
  ULONG pss = BCRYPT_PAD_PSS;  // expect:  | library |  |
  BCryptDestroyKey(key);  // expect:  | library |  |
  BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, out, 4, &len, 0);  // expect:  |  | inspect |
  BCryptOpenAlgorithmProvider(&alg, L"SHA1", NULL, 0);  // expect: SHA-1 | hash |  |
  BCryptOpenAlgorithmProvider(&alg, L"RC4", NULL, 0);  // expect: RC4 | stream cipher |  |
  BCryptOpenAlgorithmProvider(&alg, BCRYPT_MLKEM_ALGORITHM, NULL, 0);  // expect: ML-KEM | KEM |  |, ML-KEM | KEM |  |
}

void flag_sets(void *nkey, PUCHAR in, PUCHAR sig, ULONG n, ULONG len) {
  NCryptSignHash(nkey, NULL, in, 32, sig, n, &len, NCRYPT_PAD_PSS_FLAG | NCRYPT_SILENT_FLAG);  // expect:  | library |  |,  | signature | sign |
}

void kdf_names(void *secret, PUCHAR out, ULONG len) {
  BCryptDeriveKey(secret, BCRYPT_KDF_RAW_SECRET, NULL, out, 32, &len, 0);  // expect:  | shared secret |  |,  | shared secret |  |
  BCryptDeriveKey(secret, BCRYPT_KDF_HMAC, NULL, out, 32, &len, 0);  // expect:  | KDF |  |,  | KDF | derive-key |
  BCryptOpenAlgorithmProvider(&secret, BCRYPT_TLS1_1_KDF_ALGORITHM, NULL, 0);  // expect: TLS-PRF-MD5-SHA1 | KDF |  |, TLS-PRF-MD5-SHA1 | KDF |  |
}

void wtls_curves(void) {
  LPCWSTR w7 = BCRYPT_ECC_CURVE_WTLS7;  // expect: secp160r2 | domain parameters |  | 80
  LPCWSTR w9 = BCRYPT_ECC_CURVE_WTLS9;  // expect: wtls9 | domain parameters |  | 80
  LPCWSTR w12 = BCRYPT_ECC_CURVE_WTLS12;  // expect: P-224 | domain parameters |  | 112
}

void no_padding(void *nkey, PUCHAR in, PUCHAR out, ULONG n, ULONG len) {
  NCryptEncrypt(nkey, in, n, NULL, out, n, &len, NCRYPT_NO_PADDING_FLAG);  // expect:  |  | encrypt |,  | library |  |
}

void redraft(void *alg, void *key, void *info, PUCHAR h, PUCHAR sig, PUCHAR out, ULONG n, ULONG len, void *params) {
  void *des3 = BCRYPT_3DES_CBC_ALG_HANDLE;  // expect: 3DES-3KEY-CBC | block cipher |  | 112
  LPCWSTR composite = BCRYPT_COMPOSITE_MLDSA_PARAMETER_SET_44_ECDSA_P256_SHA256;  // expect: Composite-ML-DSA-SHA-256 | signature |  |
  void *md5 = BCRYPT_HMAC_MD5_ALG_HANDLE;  // expect: HMAC-MD5 | MAC |  |
  LPCWSTR des = NCRYPT_DES_ALGORITHM_GROUP;  // expect: 3DES or DES | block cipher |  |
  BCryptKeyDerivation(key, &params, out, 32, &len, 0);  // expect:  |  | derive-key |
  BCryptGenRandom(alg, out, n, 0);  // expect:  | RNG | generate-random |
  BCryptSignHash(key, &info, h, 32, sig, n, &len, BCRYPT_PAD_PSS);  // expect:  | signature | sign |,  | library |  |
}

void ncrypt_names(void *p, void *k, void *h) {
  NCryptCreatePersistedKey(p, &k, NCRYPT_RSA_ALGORITHM, NULL, 0, 0);  // expect: RSA |  |  |, RSA |  | generate-key |
  BCryptOpenAlgorithmProvider(&h, NCRYPT_SHA256_ALGORITHM, NULL, 0);  // expect: SHA-256 | hash |  |, SHA-256 | hash |  |
}

void kdf_literals(void *secret, PUCHAR out, ULONG len) {
  BCryptDeriveKey(secret, L"TRUNCATE", NULL, out, 32, &len, 0);  // expect:  | shared secret |  |
  NCryptDeriveKey(secret, L"TRUNCATE", NULL, out, 32, &len, 0);  // expect:  | shared secret |  |
  BCryptDeriveKey(secret, L"HASH", NULL, out, 32, &len, 0);  // expect:  | KDF | derive-key |
  NCryptDeriveKey(secret, L"HMAC", NULL, out, 32, &len, 0);  // expect:  | KDF | derive-key |
}
