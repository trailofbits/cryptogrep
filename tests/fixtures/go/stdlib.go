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
	block, _ := aes.NewCipher(key)  // expect: AES | |
	gcm, _ := cipher.NewGCM(block)  // expect: AES-GCM | |
	nonce := make([]byte, gcm.NonceSize())  // expect: AES-GCM | inspect |
	rand.Read(nonce)  // expect: OS-RNG | generate-random |
	return gcm.Seal(nil, nonce, plaintext, nil)  // expect: AES-GCM | encrypt |
}

func Hashes(data []byte) {
	sha.New()  // expect: SHA-512 | hash |
	Sum(data)  // expect: MD5 | hash |
	mac := hmac.New(sha256.New, data)  // expect: SHA-256 | hash |, HMAC-SHA-256 | authenticate |
	mac.Write(data)  // expect: HMAC | authenticate |
}

func Seal(block cipher.Block, nonce, plaintext []byte) []byte {  // expect: block-cipher | |
	gcm, _ := cipher.NewGCM(block)  // expect: aead | |
	return gcm.Seal(nil, nonce, plaintext, nil)  // expect: aead | encrypt |
}
