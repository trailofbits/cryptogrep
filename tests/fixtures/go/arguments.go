package fixtures

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"io"
)

const bits = 3072

func Keys(r io.Reader, n int, digest []byte) {
	rsa.GenerateKey(rand.Reader, 1024)  // expect: RSA-1024 | | generate-key | 80, OS-RNG | RNG | generate-random |
	rsa.GenerateKey(rand.Reader, bits)  // expect: RSA-3072 | | generate-key | 128, OS-RNG | RNG | generate-random |
	rsa.GenerateKey(r, n)  // expect: RSA | | generate-key |
	priv, _ := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)  // expect: ECDSA-P-224 | signature | generate-key | 112, P-224 | domain parameters | | 112, OS-RNG | RNG | generate-random |
	ecdsa.SignASN1(rand.Reader, priv, digest)  // expect: ECDSA-P-224 | signature | sign | 112, OS-RNG | RNG | generate-random |
	priv.Sign(rand.Reader, digest, crypto.SHA256)  // expect: ECDSA-P-224-SHA-256 | signature | sign | 112, OS-RNG | RNG | generate-random |, SHA-256 | hash | |
	k, _ := rsa.GenerateKey(rand.Reader, 2048)  // expect: RSA-2048 | | generate-key | 112, OS-RNG | RNG | generate-random |
	rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA1, digest)  // expect: RSASSA-PKCS1-2048-SHA-1 | signature | sign | 112, OS-RNG | RNG | generate-random |, SHA-1 | hash | |
	k.Sign(rand.Reader, digest, crypto.SHA256)  // expect: RSASSA-PKCS1-2048-SHA-256 | signature | sign | 112, OS-RNG | RNG | generate-random |, SHA-256 | hash | |
	k.Public()  // expect: RSA-2048 | public key | inspect | 112
	x509.MarshalPKCS8PrivateKey(k)  // expect: RSA-2048 | private key | serialize | 112
	x509.MarshalPKCS1PrivateKey(k)  // expect: RSA-2048 | private key | serialize | 112
	crypto.Hash(5)  // expect: SHA-256 | hash | |
	x, _ := ecdh.P256().GenerateKey(rand.Reader)  // expect: ECDH-P-256 | private key | generate-key | 128, ECDH-P-256 | domain parameters | | 128, OS-RNG | RNG | generate-random |
	x.Bytes()  // expect: ECDH-P-256 | private key | serialize | 128
	hpke.NewKEM(0x0020)  // expect: DHKEM-X25519 | KEM | | 128
	hpke.NewAEAD(1)  // expect: AES-128-GCM | AEAD | | 128
	hpke.NewKDF(3)  // expect: HKDF-SHA-512 | KDF | |
}

func Ciphers(key, nonce, msg []byte) {
	block, _ := aes.NewCipher(key)  // expect: AES | block cipher | |
	gcm, _ := cipher.NewGCM(block)  // expect: AES-GCM | AEAD | |
	gcm.Seal(nil, nonce, msg, nil)  // expect: AES-GCM | AEAD | encrypt |
	b, _ := aes.NewCipher(key)  // expect: AES | block cipher | |
	b, _ = des.NewCipher(key)  // expect: DES | block cipher | | 56
	cipher.NewCBCEncrypter(b, nonce)  // expect: DES-CBC | block cipher | encrypt | 56
	cbc := cipher.NewCBCDecrypter(block, nonce)  // expect: AES-CBC | block cipher | decrypt |
	cbc.CryptBlocks(msg, msg)  // expect: AES-CBC | block cipher | decrypt |
	ctr := cipher.NewCFBEncrypter(block, nonce)  // expect: AES-CFB | block cipher | encrypt |
	ctr.XORKeyStream(msg, msg)  // expect: AES-CFB | block cipher | encrypt |
	h := hmac.New(sha256.New, key)  // expect: HMAC-SHA-256 | MAC | authenticate |, SHA-256 | hash | hash |
	h.Write(msg)  // expect: HMAC | MAC | authenticate |
	crypto.SHA256.New()  // expect: SHA-256 | hash | hash |, SHA-256 | hash | |
	s := sha256.New()  // expect: SHA-256 | hash | hash |
	s.Sum(nil)  // expect: SHA-256 | hash | hash |
}

// The key's algorithm fixes its curve, which the key's later uses keep.
func X25519Key() {
	k, _ := ecdh.X25519().GenerateKey(rand.Reader)  // expect: X25519 | private key | generate-key | 128, X25519 | domain parameters | | 128, OS-RNG | RNG | generate-random |
	k.PublicKey()  // expect: X25519 | public key | inspect | 128
	k.Bytes()  // expect: X25519 | private key | serialize | 128
}
