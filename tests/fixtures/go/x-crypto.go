package fixtures

import (
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/ocsp"
	"golang.org/x/crypto/sha3"
	"golang.org/x/crypto/ssh"
)

func Seal(key, nonce, msg []byte) []byte {
	aead, _ := chacha20poly1305.New(key)  // expect: ChaCha20-Poly1305 | | 256
	return aead.Seal(nil, nonce, msg, nil)  // expect: ChaCha20-Poly1305 | encrypt | 256
}

func Passwords(password, salt []byte) {
	argon2.IDKey(password, salt, 1, 64*1024, 4, 32)  // expect: Argon2id | derive-key |
	bcrypt.GenerateFromPassword(password, bcrypt.MinCost)  // expect: bcrypt | hash |, bcrypt | inspect |
}

func Shake(data []byte) {
	h := sha3.NewShake256()  // expect: SHAKE256 | hash |
	h.Write(data)  // expect: SHAKE256 | hash |
}

func Client(signer ssh.Signer) *ssh.ClientConfig {  // expect: signature | |, SSH 2 | configure |
	config := &ssh.ClientConfig{  // expect: SSH 2 | configure |
		HostKeyCallback:   ssh.InsecureIgnoreHostKey(),  // expect: SSH 2 | configure |, SSH 2 | configure |
		HostKeyAlgorithms: []string{ssh.KeyAlgoRSA},  // expect: SSH 2 | configure |, RSASSA-PKCS1-SHA-1 |  |
	}
	config.Ciphers = []string{ssh.InsecureCipherAES128CBC}  // expect: SSH 2 | configure |, AES-128-CBC | | 128
	return config
}

func Sign(signer ssh.Signer, data []byte) {  // expect: signature |  |
	signer.Sign(nil, data)  // expect: signature | sign |
	signer.PublicKey().Marshal()  // expect: public key | serialize |, public key | inspect |
}

func OCSP(cert, issuer []byte) {
	ocsp.CreateRequest(nil, nil, &ocsp.RequestOptions{Hash: 0})  // expect: OCSP | serialize |, OCSP | configure |, hash | configure |
}
