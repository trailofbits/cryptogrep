package fixtures

import (
	"crypto/aes"
	"crypto/sha256"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/ocsp"
	"golang.org/x/crypto/sha3"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/xts"
)

func Seal(key, nonce, msg []byte) []byte {
	aead, _ := chacha20poly1305.New(key)  // expect: ChaCha20-Poly1305 | AEAD | | 256
	return aead.Seal(nil, nonce, msg, nil)  // expect: ChaCha20-Poly1305 | AEAD | encrypt | 256
}

func Passwords(password, salt []byte) {
	argon2.IDKey(password, salt, 1, 64*1024, 4, 32)  // expect: Argon2id | password hash | derive-key |
	bcrypt.GenerateFromPassword(password, bcrypt.MinCost)  // expect: bcrypt | password hash | hash |, bcrypt | password hash | inspect |
}

func Shake(data []byte) {
	h := sha3.NewShake256()  // expect: SHAKE256 | XOF | hash |
	h.Write(data)  // expect: SHAKE256 | XOF | hash |
}

func Blake2X(key, data []byte) {
	b, _ := blake2b.NewXOF(blake2b.OutputLengthUnknown, key)  // expect: BLAKE2Xb | XOF | hash |, BLAKE2Xb | XOF | inspect |
	b.Write(data)  // expect: BLAKE2Xb | XOF | hash |
	s, _ := blake2s.NewXOF(32, nil)  // expect: BLAKE2Xs | XOF | hash |
	s.Read(data)  // expect: BLAKE2Xs | XOF | hash |
}

func Client(signer ssh.Signer) *ssh.ClientConfig {  // expect: | signature | |, SSH 2 | protocol | configure |
	config := &ssh.ClientConfig{  // expect: SSH 2 | protocol | configure |
		HostKeyCallback:   ssh.InsecureIgnoreHostKey(),  // expect: SSH 2 | protocol | configure |, SSH 2 | protocol | configure |
		HostKeyAlgorithms: []string{ssh.KeyAlgoRSA},  // expect: SSH 2 | protocol | configure |, RSASSA-PKCS1-SHA-1 | signature | |
	}
	config.Ciphers = []string{ssh.InsecureCipherAES128CBC}  // expect: SSH 2 | protocol | configure |, AES-128-CBC | block cipher | | 128
	return config
}

func Sign(signer ssh.Signer, data []byte) {  // expect: | signature | |
	signer.Sign(nil, data)  // expect: | signature | sign |
	signer.PublicKey().Marshal()  // expect: | public key | serialize |, | public key | inspect |
}

func OCSP(cert, issuer []byte) {
	ocsp.CreateRequest(nil, nil, &ocsp.RequestOptions{Hash: 0})  // expect: OCSP | protocol | serialize |, OCSP | protocol | configure |, | hash | configure |
}

func Arguments(signer ssh.AlgorithmSigner, secret, salt, data []byte) {  // expect: | signature | |
	hkdf.New(sha256.New, secret, salt, nil)  // expect: HKDF-SHA-256 | KDF | derive-key |, SHA-256 | hash | hash |
	signer.SignWithAlgorithm(nil, data, "rsa-sha2-256")  // expect: RSASSA-PKCS1-SHA-256 | signature | sign |
	signer.SignWithAlgorithm(nil, data, ssh.KeyAlgoECDSA384)  // expect: ECDSA-P-384-SHA-384 | signature | sign | 192, ECDSA-P-384-SHA-384 | signature | | 192
	signer.SignWithAlgorithm(nil, data, "RSA-SHA2-256")  // expect: | signature | sign |
	c, _ := xts.NewCipher(aes.NewCipher, secret)  // expect: AES-XTS | block cipher | |, AES | block cipher | |
	c.Encrypt(data, data, 0)  // expect: AES-XTS | block cipher | encrypt |
}
