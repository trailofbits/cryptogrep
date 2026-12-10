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
	block, _ := aes.NewCipher(key)  // expect: AES | | unknown
	gcm, _ := cipher.NewGCM(block)  // expect: aead | | unknown
	nonce := make([]byte, gcm.NonceSize())
	rand.Read(nonce)  // expect: OS-RNG | generate-random |
	return gcm.Seal(nil, nonce, plaintext, nil)
}

func Hashes(data []byte) {
	sha.New()  // expect: SHA-512 | hash |
	Sum(data)  // expect: MD5 | hash |
	mac := hmac.New(sha256.New, data)  // expect: HMAC | authenticate |, SHA-256 | hash |
	mac.Write(data)
}
