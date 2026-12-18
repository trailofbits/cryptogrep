package examples

import (
	"crypto/rand"
	"crypto/subtle"

	"golang.org/x/crypto/ssh"
)

func sign(pem, msg []byte) {
	key, _ := ssh.ParseRawPrivateKey(pem)  // expect: | private key | parse |
	signer, _ := ssh.NewSignerFromKey(key)  // expect: | signature | configure |
	signer.Sign(rand.Reader, msg)  // expect: | signature | sign |, OS-RNG | RNG | |
}

func compare(a, b []byte) int {
	return subtle.ConstantTimeCompare(a, b)  // expect: | utility | compare |
}
