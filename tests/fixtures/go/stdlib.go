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
	block, _ := aes.NewCipher(key)  // expect: algorithm/symmetric/block-cipher/AES
	gcm, _ := cipher.NewGCM(block)  // expect: generic/Crypto
	nonce := make([]byte, gcm.NonceSize())
	rand.Read(nonce)  // expect: library/crypto
	return gcm.Seal(nil, nonce, plaintext, nil)
}

func Hashes(data []byte) {
	sha.New()  // expect: algorithm/hash/SHA2
	Sum(data)  // expect: algorithm/hash/MD5
	mac := hmac.New(sha256.New, data)  // expect: algorithm/mac/HMAC, algorithm/hash/SHA2
	mac.Write(data)
}
