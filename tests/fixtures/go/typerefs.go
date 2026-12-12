package fixtures

import (
	"crypto/cipher"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"hash"
)

var block cipher.Block  // expect: | block cipher | |

const curve tls.CurveID = 23  // expect: TLS | protocol | configure |

type keys struct {
	private *rsa.PrivateKey  // expect: RSA | private key | |
	hash.Hash  // expect: | hash | |
}

type opener interface {
	Open(aead cipher.AEAD) cipher.Stream  // expect: | AEAD | |, | block cipher or stream cipher | |
}

type pool[T cipher.Block] struct{ blocks []T }  // expect: | block cipher | |

func sign(key *rsa.PrivateKey, keys map[string]*rsa.PublicKey) cipher.AEAD {  // expect: RSA | private key | |, RSA | public key | |, | AEAD | |
	return nil
}

func expressions(x any) {
	_ = new(tls.Config)  // expect: TLS | protocol | configure |
	_ = make([]tls.Certificate, 0)  // expect: | key pair | |
	_ = x.(cipher.AEAD)  // expect: | AEAD | |
	switch x.(type) {
	case cipher.Block:  // expect: | block cipher | |
	}
	_ = &tls.Config{}  // expect: TLS | protocol | configure |
	_ = (*rsa.PublicKey)(nil)  // expect: RSA | public key | |
	_ = [sha256.Size]byte{}  // expect: SHA-256 | hash | inspect |
}

type box[T any] struct{ t T }

func use[T any]() {}

func channels(in <-chan cipher.AEAD, out chan<- *rsa.PrivateKey) {  // expect: | AEAD | |, RSA | private key | |
	_ = make(chan cipher.Block)  // expect: | block cipher | |
}

var callback func(cipher.Block) hash.Hash  // expect: | block cipher | |, | hash | |

func generics() {
	_ = pool[cipher.Block]{}  // expect: | block cipher | |
	var _ box[*rsa.PublicKey]  // expect: RSA | public key | |
	use[hash.Hash]()  // expect: | hash | |
	_ = box[map[string]cipher.AEAD]{}  // expect: | AEAD | |
}
