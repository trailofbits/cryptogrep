package fixtures

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	. "crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	sha "crypto/sha512"
)

func Encrypt(key, plaintext []byte) []byte {
	block, _ := aes.NewCipher(key)  // expect: AES | block cipher | |
	gcm, _ := cipher.NewGCM(block)  // expect: AES-GCM | AEAD | |
	nonce := make([]byte, gcm.NonceSize())  // expect: AES-GCM | AEAD | inspect |
	rand.Read(nonce)  // expect: OS-RNG | RNG | generate-random |
	return gcm.Seal(nil, nonce, plaintext, nil)  // expect: AES-GCM | AEAD | encrypt |
}

func Hashes(data []byte) {
	sha.New()  // expect: SHA-512 | hash | hash |
	Sum(data)  // expect: MD5 | hash | hash |
	mac := hmac.New(sha256.New, data)  // expect: SHA-256 | hash | |, HMAC-SHA-256 | MAC | authenticate |
	mac.Write(data)  // expect: HMAC-SHA-256 | MAC | authenticate |
}

func Seal(block cipher.Block, nonce, plaintext []byte) []byte {  // expect: | block cipher | |
	gcm, _ := cipher.NewGCM(block)  // expect: | AEAD | |
	return gcm.Seal(nil, nonce, plaintext, nil)  // expect: | AEAD | encrypt |
}
