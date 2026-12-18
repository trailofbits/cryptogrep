package examples

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"

	"golang.org/x/crypto/chacha20poly1305"
)

func headerMAC(hmacKey []byte) []byte {
	hh := hmac.New(sha256.New, hmacKey)  // expect: HMAC-SHA-256 | MAC | authenticate |, SHA-256 | hash | hash |
	return hh.Sum(nil)  // expect: HMAC | MAC | authenticate |
}

func extraBytes() int {
	return chacha20poly1305.Overhead + chacha20poly1305.Overhead  // expect: ChaCha20-Poly1305 or XChaCha20-Poly1305 | AEAD | inspect | 256, ChaCha20-Poly1305 or XChaCha20-Poly1305 | AEAD | inspect | 256
}

var keySize = chacha20poly1305.KeySize  // expect: ChaCha20-Poly1305 or XChaCha20-Poly1305 | AEAD | inspect | 256
var hybrid = tls.SecP256r1MLKEM768  // expect: SecP256r1MLKEM768 | KEM | |

func hashes() {
	factory := sha256.New  // expect: SHA-256 | hash | hash |
	h := sha256.New()  // expect: SHA-256 | hash | hash |
	_, _ = factory, h
}
