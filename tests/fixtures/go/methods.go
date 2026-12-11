package fixtures

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"hash"
	"hash/crc32"
)

type sealer struct {
	aead cipher.AEAD  // expect: aead | |
	h    hash.Hash  // expect: hash | |
}

func newSealer(key []byte) (*sealer, error) {
	block, err := aes.NewCipher(key)  // expect: AES | |
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)  // expect: AES-GCM | |
	return &sealer{aead: aead, h: sha256.New()}, err  // expect: SHA-256 | hash |
}

func (s *sealer) seal(nonce, msg []byte) []byte {
	s.h.Write(msg)  // expect: hash | hash |
	return s.aead.Seal(nil, nonce, msg, nil)  // expect: aead | encrypt |
}

func digest(data []byte) []byte {
	h := crypto.SHA256.New()  // expect: SHA-256 | |, SHA-256 | hash |
	h.Write(data)  // expect: SHA-256 | hash |
	return h.Sum(nil)  // expect: SHA-256 | hash |
}

func checksum(data []byte) uint32 {
	var h hash.Hash32 = crc32.NewIEEE()  // expect: non-cryptographic-hash | |
	h.Write(data)  // expect: non-cryptographic-hash | hash |
	return h.Sum32()  // expect: non-cryptographic-hash | hash |
}

func shadowed(sha256 cipher.Block, data []byte) {  // expect: block-cipher | |
	sha256.Encrypt(data, data)  // expect: block-cipher | encrypt |
	unknown().Seal(nil, nil, nil, nil)
}

func modulus(key *rsa.PrivateKey) int {  // expect: private key (RSA) | |
	return key.PublicKey.N.BitLen()  // expect: public key (RSA) | inspect |
}

func config() *tls.Config {  // expect: TLS | configure |
	return &tls.Config{  // expect: TLS | configure |
		MinVersion:         tls.VersionTLS10,  // expect: TLS | configure |, TLS 1.0 | |
		InsecureSkipVerify: true,  // expect: TLS | configure |
		CipherSuites: []uint16{  // expect: TLS | configure |
			tls.TLS_RSA_WITH_RC4_128_SHA,  // expect: RSAES-PKCS1 | |, RC4 | |, HMAC-SHA-1 | |
		},
	}
}
