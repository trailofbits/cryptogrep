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
	rsa.GenerateKey(rand.Reader, 1024)  // expect: RSA-1024 | generate-key | 80, OS-RNG | generate-random |
	rsa.GenerateKey(rand.Reader, bits)  // expect: RSA-3072 | generate-key | 128, OS-RNG | generate-random |
	rsa.GenerateKey(r, n)  // expect: RSA | generate-key |
	priv, _ := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)  // expect: ECDSA-P-224 | generate-key | 112, domain parameters (P-224) | | 112, OS-RNG | generate-random |
	ecdsa.SignASN1(rand.Reader, priv, digest)  // expect: ECDSA-P-224 | sign | 112, OS-RNG | generate-random |
	priv.Sign(rand.Reader, digest, crypto.SHA256)  // expect: ECDSA-P-224-SHA-256 | sign | 112, OS-RNG | generate-random |, SHA-256 | |
	k, _ := rsa.GenerateKey(rand.Reader, 2048)  // expect: RSA-2048 | generate-key | 112, OS-RNG | generate-random |
	rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA1, digest)  // expect: RSASSA-PKCS1-2048-SHA-1 | sign | 112, OS-RNG | generate-random |, SHA-1 | |
	k.Sign(rand.Reader, digest, crypto.SHA256)  // expect: RSASSA-PKCS1-2048-SHA-256 | sign | 112, OS-RNG | generate-random |, SHA-256 | |
	k.Public()  // expect: public key (RSA-2048) | inspect | 112
	x509.MarshalPKCS8PrivateKey(k)  // expect: private key (RSA-2048) | serialize | 112
	x509.MarshalPKCS1PrivateKey(k)  // expect: private key (RSA-2048) | serialize | 112
	crypto.Hash(5)  // expect: SHA-256 | |
	x, _ := ecdh.P256().GenerateKey(rand.Reader)  // expect: private key (ECDH-P-256) | generate-key | 128, domain parameters (ECDH-P-256) | | 128, OS-RNG | generate-random |
	x.Bytes()  // expect: private key (ECDH-P-256) | serialize | 128
	hpke.NewKEM(0x0020)  // expect: DHKEM-Curve25519 | | 128
	hpke.NewAEAD(1)  // expect: AES-128-GCM | | 128
	hpke.NewKDF(3)  // expect: HKDF-SHA-512 | |
}

func Ciphers(key, nonce, msg []byte) {
	block, _ := aes.NewCipher(key)  // expect: AES | |
	gcm, _ := cipher.NewGCM(block)  // expect: AES-GCM | |
	gcm.Seal(nil, nonce, msg, nil)  // expect: AES-GCM | encrypt |
	b, _ := aes.NewCipher(key)  // expect: AES | |
	b, _ = des.NewCipher(key)  // expect: DES | | 56
	cipher.NewCBCEncrypter(b, nonce)  // expect: block-cipher | encrypt |
	cbc := cipher.NewCBCDecrypter(block, nonce)  // expect: AES-CBC | decrypt |
	cbc.CryptBlocks(msg, msg)  // expect: AES-CBC | decrypt |
	ctr := cipher.NewCFBEncrypter(block, nonce)  // expect: AES-CFB | encrypt |
	ctr.XORKeyStream(msg, msg)  // expect: AES-CFB | encrypt |
	h := hmac.New(sha256.New, key)  // expect: HMAC-SHA-256 | authenticate |, SHA-256 | hash |
	h.Write(msg)  // expect: HMAC | authenticate |
	crypto.SHA256.New()  // expect: SHA-256 | hash |, SHA-256 | |
	s := sha256.New()  // expect: SHA-256 | hash |
	s.Sum(nil)  // expect: SHA-256 | hash |
}
