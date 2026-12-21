package fixtures

import (
	"crypto/ecdh"
	"crypto/elliptic"

	"github.com/tink-crypto/tink-go/v2/subtle"
	"golang.org/x/crypto/curve25519"
)

func PublicKeys(out, scalar, peer *[32]byte) {
	curve25519.ScalarBaseMult(out, scalar)  // expect: X25519 | public key | derive-key | 128
	curve25519.ScalarMult(out, scalar, peer)  // expect: X25519 | key agreement | derive-key | 128
	subtle.PublicFromPrivateX25519(scalar[:])  // expect: X25519 | public key | derive-key | 128
}

func Stored(key *ecdh.PrivateKey) {  // expect: ECDH | private key | |
	key.PublicKey()  // expect: ECDH | public key | inspect |
}

func Point(c elliptic.Curve, n []byte) {  // expect: | domain parameters | |
	c.ScalarBaseMult(n)  // expect: | domain parameters | |
}
