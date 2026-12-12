package fixtures

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"

	"github.com/tink-crypto/tink-go/v2/aead"
	"github.com/tink-crypto/tink-go/v2/hybrid"
	"github.com/tink-crypto/tink-go/v2/keyset"
	"github.com/tink-crypto/tink-go/v2/mac"
	"github.com/tink-crypto/tink-go/v2/signature"
)

func Ciphers(key []byte) {
	des.NewCipher(key)  // expect: DES | | 56
	des.NewTripleDESCipher(key)  // expect: 3DES | |
	rc4.NewCipher(key)  // expect: RC4 | |
	block, _ := aes.NewCipher(key)  // expect: AES | |
	cipher.NewGCM(block)  // expect: AES-GCM | |
}

func Hashes(data []byte) {
	md5.Sum(data)  // expect: MD5 | hash |
	sha1.Sum(data)  // expect: SHA-1 | hash |
}

func PublicKey(pub *rsa.PublicKey, priv *rsa.PrivateKey, dsaPriv *dsa.PrivateKey, ecPriv *ecdsa.PrivateKey, edPriv ed25519.PrivateKey, der, digest []byte) {  // expect: public key (RSA) | |, private key (RSA) | |, private key (DSA) | |, private key (ECDSA) | |, private key (Ed25519) | | 128
	rsa.EncryptPKCS1v15(rand.Reader, pub, digest)  // expect: RSAES-PKCS1 | encrypt |, OS-RNG | generate-random |
	rsa.SignPSS(rand.Reader, priv, crypto.SHA256, digest, nil)  // expect: OS-RNG | generate-random |, SHA-256 | |, RSASSA-PSS-SHA-256 | sign |
	dsa.Sign(rand.Reader, dsaPriv, digest)  // expect: DSA | sign |, OS-RNG | generate-random |
	ed25519.Sign(edPriv, digest)  // expect: Ed25519 | sign | 128
	ecdsa.Sign(rand.Reader, ecPriv, digest)  // expect: ECDSA | sign |, OS-RNG | generate-random |
	elliptic.P224()  // expect: domain parameters (P-224) | | 112
	elliptic.P256()  // expect: domain parameters (P-256) | | 128
	x509.ParsePKCS1PrivateKey(der)  // expect: private key (RSA) | parse |
	rand.Read(digest)  // expect: OS-RNG | generate-random |
}

func Tink() {
	keyset.NewHandle(aead.ChaCha20Poly1305KeyTemplate())  // expect: key (ChaCha20-Poly1305) | generate-key | 256, ChaCha20-Poly1305 | | 256
	mac.AESCMACTag128KeyTemplate()  // expect: AES-256-CMAC | | 256
	signature.ECDSAP384KeyWithoutPrefixTemplate()  // expect: ECDSA-P-384-SHA-512 | | 192
	signature.RSA_SSA_PSS_3072_SHA256_32_F4_Key_Template()  // expect: RSASSA-PSS-3072-SHA-256 | | 128
	hybrid.DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_AES_256_GCM_Key_Template()  // expect: HPKE-Curve25519-SHA-256 | | 128
	keyset.NewHandle(nil)  // expect: key | generate-key |
}
