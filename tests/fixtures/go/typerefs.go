package fixtures

import (
	"crypto/cipher"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"hash"
)

var block cipher.Block  // expect: block-cipher | |

const curve tls.CurveID = 23  // expect: TLS | configure |

type keys struct {
	private *rsa.PrivateKey  // expect: private key (RSA) | |
	hash.Hash  // expect: hash | |
}

type opener interface {
	Open(aead cipher.AEAD) cipher.Stream  // expect: aead | |, | |
}

type pool[T cipher.Block] struct{ blocks []T }  // expect: block-cipher | |

func sign(key *rsa.PrivateKey, keys map[string]*rsa.PublicKey) cipher.AEAD {  // expect: private key (RSA) | |, public key (RSA) | |, aead | |
	return nil
}

func expressions(x any) {
	_ = new(tls.Config)  // expect: TLS | configure |
	_ = make([]tls.Certificate, 0)  // expect: key pair | |
	_ = x.(cipher.AEAD)  // expect: aead | |
	switch x.(type) {
	case cipher.Block:  // expect: block-cipher | |
	}
	_ = &tls.Config{}  // expect: TLS | configure |
	_ = (*rsa.PublicKey)(nil)  // expect: public key (RSA) | |
	_ = [sha256.Size]byte{}  // expect: SHA-256 | inspect |
}

type box[T any] struct{ t T }

func use[T any]() {}

func channels(in <-chan cipher.AEAD, out chan<- *rsa.PrivateKey) {  // expect: aead | |, private key (RSA) | |
	_ = make(chan cipher.Block)  // expect: block-cipher | |
}

var callback func(cipher.Block) hash.Hash  // expect: block-cipher | |, hash | |

func generics() {
	_ = pool[cipher.Block]{}  // expect: block-cipher | |
	var _ box[*rsa.PublicKey]  // expect: public key (RSA) | |
	use[hash.Hash]()  // expect: hash | |
	_ = box[map[string]cipher.AEAD]{}  // expect: aead | |
}
