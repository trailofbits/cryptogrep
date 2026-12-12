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
	aead cipher.AEAD  // expect: | AEAD | |
	h    hash.Hash  // expect: | hash | |
}

func newSealer(key []byte) (*sealer, error) {
	block, err := aes.NewCipher(key)  // expect: AES | block cipher | |
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)  // expect: AES-GCM | AEAD | |
	return &sealer{aead: aead, h: sha256.New()}, err  // expect: SHA-256 | hash | hash |
}

func (s *sealer) seal(nonce, msg []byte) []byte {
	s.h.Write(msg)  // expect: | hash | |
	return s.aead.Seal(nil, nonce, msg, nil)  // expect: | AEAD | encrypt |
}

func digest(data []byte) []byte {
	h := crypto.SHA256.New()  // expect: SHA-256 | hash | |, SHA-256 | hash | hash |
	h.Write(data)  // expect: SHA-256 | hash | hash |
	return h.Sum(nil)  // expect: SHA-256 | hash | hash |
}

func checksum(data []byte) uint32 {
	var h hash.Hash32 = crc32.NewIEEE()  // expect: | non-cryptographic hash | |
	h.Write(data)  // expect: | non-cryptographic hash | hash |
	return h.Sum32()  // expect: | non-cryptographic hash | hash |
}

func shadowed(sha256 cipher.Block, data []byte) {  // expect: | block cipher | |
	sha256.Encrypt(data, data)  // expect: | block cipher | encrypt |
	unknown().Seal(nil, nil, nil, nil)
}

func modulus(key *rsa.PrivateKey) int {  // expect: RSA | private key | |
	return key.PublicKey.N.BitLen()  // expect: RSA | public key | inspect |
}

func config() *tls.Config {  // expect: TLS | protocol | configure |
	return &tls.Config{  // expect: TLS | protocol | configure |
		MinVersion:         tls.VersionTLS10,  // expect: TLS | protocol | configure |, TLS 1.0 | protocol | |
		InsecureSkipVerify: true,  // expect: TLS | protocol | configure |
		CipherSuites: []uint16{  // expect: TLS | protocol | configure |
			tls.TLS_RSA_WITH_RC4_128_SHA,  // expect: RSAES-PKCS1 | public-key encryption | |, RC4 | stream cipher | |, HMAC-SHA-1 | MAC | |
		},
	}
}
