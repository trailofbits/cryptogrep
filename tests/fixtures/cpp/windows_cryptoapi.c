#define SCHANNEL_USE_BLACKLISTS
#include <windows.h>
#include <wincrypt.h>
#include <schannel.h>
#include <wintrust.h>

void keys(unsigned long prov, unsigned long p, unsigned long key, BYTE *buf, DWORD n, DWORD size) {
  HCRYPTPROV other;  // expect:  | key storage |  |
  unsigned long hash, h, k, mode;
  CryptGenKey(prov, CALG_KEA_KEYX, 0, &key);  // expect: KEA | key agreement | generate-key | 80, KEA | key agreement |  | 80
  CryptGenKey(prov, AT_KEYEXCHANGE, RSA1024BIT_KEY, &key);  // expect:  |  | generate-key |,  | key pair |  |,  | library |  |
  CryptGenKey(p, CALG_RSA_KEYX, RSA1024BIT_KEY, &k);  // expect: RSA-1024 | public-key encryption | generate-key | 80, RSA | public-key encryption |  |,  | library |  |
  CryptGenKey(p, CALG_RSA_KEYX, (2048 << 16) | CRYPT_EXPORTABLE, &k);  // expect: RSA | public-key encryption | generate-key |, RSA | public-key encryption |  |
  CryptGenKey(p, CALG_AES_256, 0, &k);  // expect: AES-256 | block cipher | generate-key | 256, AES-256 | block cipher |  | 256
  CryptGenKey(prov, CALG_RC4, 0, &k);  // expect: RC4 | stream cipher | generate-key |, RC4 | stream cipher |  |
  CryptSetKeyParam(key, KP_MODE, (BYTE *)&mode, 0);  // expect:  | key | configure |
  CryptEncrypt(key, 0, TRUE, CRYPT_OAEP, buf, &n, size);  // expect:  |  | encrypt |,  | library |  |
  CryptEncrypt(key, 0, TRUE, 0, buf, &n, size);  // expect:  |  | encrypt |
  CryptGenRandom(prov, 16, buf);  // expect:  | RNG | generate-random |
  CryptCreateHash(prov, CALG_MAC, key, 0, &hash);  // expect: CBC-MAC | MAC | hash |, CBC-MAC | MAC |  |
  CryptCreateHash(prov, CALG_SSL3_SHAMD5, 0, 0, &hash);  // expect: MD5-SHA1 | hash | hash |, MD5-SHA1 | hash |  |
  CryptCreateHash(p, CALG_HUGHES_MD5, 0, 0, &h);  // expect: MD5 | hash | hash |, MD5 | hash |  |
  CryptCreateHash(p, CALG_HMAC, key, 0, &h);  // expect: HMAC | MAC | hash |, HMAC | MAC |  |
  CryptCreateHash(p, CALG_TLS1PRF, 0, 0, &h);  // expect: TLS-PRF-MD5-SHA1 | KDF | hash |, TLS-PRF-MD5-SHA1 | KDF |  |
  CryptCreateHash(prov, CALG_MD5, 0, 0, &h);  // expect: MD5 | hash | hash |, MD5 | hash |  |
  DWORD type = PROV_RSA_AES;  // expect:  | library |  |
}

void ids(void) {
  ALG_ID a = CALG_TEK;  // expect:  | library |  |, Skipjack | block cipher |  | 80
  ALG_ID b = CALG_TLS1_MASTER;  // expect:  | library |  |, TLS | protocol |  |
  ALG_ID c = CALG_RSA_KEYX;  // expect:  | library |  |, RSA | public-key encryption |  |
}

void certs(unsigned long msg, void *para, void *store, void *chain, void *st, BYTE *der, DWORD n,
           BYTE *out, DWORD len, CERT_PUBLIC_KEY_INFO *info, CERT_INFO *ci) {  // expect:  | public key |  |,  | certificate |  |
  CERT_CHAIN_POLICY_PARA policy;  // expect:  | certificate | validate |
  CMC_DATA_INFO request;  // expect:  | CSR |  |
  policy.dwFlags = CERT_CHAIN_POLICY_IGNORE_ALL_NOT_TIME_VALID_FLAGS;  // expect:  | certificate | validate |
  CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, chain, &policy, st);  // expect:  | certificate | validate |,  | certificate | validate |, TLS | protocol | validate |
  CertFindCertificateInStore(store, X509_ASN_ENCODING, 0, CERT_FIND_ANY, NULL, NULL);  // expect:  | certificate |  |
  CryptHashPublicKeyInfo(0, 0, 0, X509_ASN_ENCODING, info, out, &n);  // expect: MD5 | hash | hash |
  CryptHashCertificate(0, 0, 0, der, n, out, &len);  // expect: SHA-1 | hash | hash |
  CryptHashCertificate2(BCRYPT_SHA1_ALGORITHM, 0, NULL, der, n, out, &len);  // expect: SHA-1 | hash | hash |, SHA-1 | hash |  |
  ci->SignatureAlgorithm.pszObjId = szOID_RSA_SHA1RSA;
  CryptMsgControl(msg, 0, CMSG_CTRL_DECRYPT, para);  // expect: CMS | protocol | decrypt |,  | library |  |
  CryptSignMessage(para, FALSE, 1, NULL, NULL, out, &n);  // expect: CMS | protocol | sign |
  WinVerifyTrust(NULL, NULL, NULL);  // expect:  | signature | verify |
  CryptProtectData(NULL, NULL, NULL, NULL, NULL, 0, NULL);  // expect:  | AEAD | encrypt |
}

void tls(BYTE *buf, DWORD n) {
  SCHANNEL_CRED cred;  // expect: TLS | protocol | configure |
  cred.grbitEnabledProtocols = SP_PROT_TLS1_0_CLIENT;  // expect: TLS | protocol | configure |, TLS 1.0 | protocol |  |
  cred.grbitEnabledProtocols = SP_PROT_TLS1_1PLUS;  // expect: TLS | protocol | configure |, TLS 1.1 | protocol |  |, TLS 1.2 | protocol |  |, TLS 1.3 | protocol |  |
  cred.grbitEnabledProtocols = SP_PROT_PCT1_CLIENT;  // expect: TLS | protocol | configure |,  | library |  |
  cred.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION;  // expect: TLS | protocol | configure |, TLS | protocol | validate |
  SslGenerateRandomBits(buf, n);  // expect:  | RNG | generate-random |
}

void masters(void) {
  ALG_ID ssl3 = CALG_SSL3_MASTER;  // expect:  | library |  |, SSL 3.0 | protocol |  |
  ALG_ID ssl2 = CALG_SSL2_MASTER;  // expect:  | library |  |, SSL 2.0 | protocol |  |
  PKCS12_PBES2_EXPORT_PARAMS pbes2;  // expect: PBES2 | block cipher |  |
}

void flag_sets(unsigned long p, unsigned long k) {
  CryptGenKey(p, CALG_RSA_KEYX, RSA1024BIT_KEY | CRYPT_EXPORTABLE, &k);  // expect: RSA-1024 | public-key encryption | generate-key | 80, RSA | public-key encryption |  |,  | library |  |
}

void memory(BYTE *buf, DWORD n) {
  CryptProtectMemory(buf, n, 0);  // expect:  | block cipher | encrypt |
  CryptUnprotectMemory(buf, n, 0);  // expect:  | block cipher | decrypt |
}

void placeholders(void) {
  ALG_ID none = CALG_NO_SIGN;  // expect:  | library |  |,  | library |  |
}

void redraft(void *h, unsigned long p, unsigned long hash, unsigned long k, LPCWSTR url, BYTE *data, DWORD n, void *ctx) {
  CertCloseServerOcspResponse(h, 0);  // expect:  | library |  |
  CryptDeriveKey(p, CALG_AES_128, hash, 0, &k);  // expect: CAPI-KDF | KDF | derive-key |, AES-128 | block cipher | derive-key | 128, AES-128 | block cipher |  | 128
  TLS_PARAMETERS tp;  // expect: TLS | protocol | configure |
  tp.grbitDisabledProtocols = SP_PROT_TLS1_0;  // expect: TLS | protocol | configure |, TLS 1.0 | protocol |  |
  SCHANNEL_CRED cred;  // expect: TLS | protocol | configure |
  cred.dwFlags = SCH_CRED_REVOCATION_CHECK_CHAIN;  // expect: TLS | protocol | configure |,  | library |  |
  SSL_EXTRA_CERT_CHAIN_POLICY_PARA x;  // expect:  | certificate | validate |, TLS | protocol | validate |
  ALG_ID rc4 = CALG_RC4;  // expect:  | library |  |, RC4 | stream cipher |  |
  CRYPT_ALGORITHM_IDENTIFIER alg;  // expect:  |  |  |
  CRYPT_AES_256_KEY_STATE s;  // expect: AES-256 | secret key |  | 256
  KEAPUBKEY kea;  // expect: KEA | public key |  | 80
  CRYPT_PKCS12_PBE_PARAMS pbe;  // expect: PKCS12-KDF | password hash |  |
  ALG_ID mek = CALG_CYLINK_MEK;  // expect:  | library |  |, DES | block cipher |  | 40
  ALG_ID third = CALG_THIRDPARTY_HASH;  // expect:  | library |  |,  | hash |  |
  SCHANNEL_ALG sa;  // expect:  |  | configure |
  TEKPUBKEY t;  // expect: Skipjack | secret key |  | 80
  CryptRetrieveTimeStamp(url, 0, 0, NULL, data, n, NULL, NULL, NULL, &ctx, NULL, NULL);  // expect: CMS | protocol | verify |
  WintrustSetRegPolicyFlags(WTPF_IGNOREREVOKATION);  // expect:  | signature | configure |
}

void cylink_mek(void *p, void *k, void *h) {
  CryptGenKey(p, CALG_CYLINK_MEK, 0, &k);  // expect: DES | block cipher | generate-key | 40, DES | block cipher |  | 40
  CryptDeriveKey(p, CALG_CYLINK_MEK, h, 0, &k);  // expect: CAPI-KDF | KDF | derive-key |, DES | block cipher | derive-key | 40, DES | block cipher |  | 40
}
