package fixtures

import (
	"context"

	"github.com/tink-crypto/tink-go-awskms/v3/integration/awskms"
	"github.com/tink-crypto/tink-go-gcpkms/v2/integration/gcpkms"
	"github.com/tink-crypto/tink-go/v2/aead"
	aeadsubtle "github.com/tink-crypto/tink-go/v2/aead/subtle"
	registry "github.com/tink-crypto/tink-go/v2/core/registry"
	"github.com/tink-crypto/tink-go/v2/daead/aessiv"
	"github.com/tink-crypto/tink-go/v2/jwt"
	"github.com/tink-crypto/tink-go/v2/jwt/jwthmac"
	"github.com/tink-crypto/tink-go/v2/keyset"
	macsubtle "github.com/tink-crypto/tink-go/v2/mac/subtle"
	"github.com/tink-crypto/tink-go/v2/signature"
	"github.com/tink-crypto/tink-go/v2/signature/rsassapkcs1"
	signaturesubtle "github.com/tink-crypto/tink-go/v2/signature/subtle"
	streamingsubtle "github.com/tink-crypto/tink-go/v2/streamingaead/subtle"
	"github.com/tink-crypto/tink-go/v2/subtle"
)

func Tink() {
	handle, _ := keyset.NewHandle(aead.AES256GCMKeyTemplate())  // expect: key (AES-256-GCM) | generate-key | 256, AES-256-GCM | | 256
	primitive, _ := aead.New(handle)  // expect: AES-256-GCM | | 256
	ciphertext, _ := primitive.Encrypt([]byte("plaintext"), nil)  // expect: AES-256-GCM | encrypt | 256
	primitive.Decrypt(ciphertext, nil)  // expect: AES-256-GCM | decrypt | 256
	registry.NewKey(nil)  // expect: key | generate-key |
	awskms.NewClient(context.Background(), "aws-kms://")  // expect: library | |
	signer, _ := gcpkms.NewGRPCSigner("key", nil)  // expect: signature | sign |
	signer.Sign([]byte("message"))  // expect: signature | sign |
}

func Keysets(r keyset.Reader, data []byte) {  // expect: key | |
	private, _ := keyset.NewHandle(signature.ECDSAP384SHA384KeyTemplate())  // expect: key (ECDSA-P-384-SHA-384) | generate-key | 192, ECDSA-P-384-SHA-384 | | 192
	public, _ := private.Public()  // expect: public key (ECDSA-P-384-SHA-384) | inspect | 192
	verifier, _ := signature.NewVerifier(public)  // expect: ECDSA-P-384-SHA-384 | verify | 192
	verifier.Verify(data, data)  // expect: ECDSA-P-384-SHA-384 | verify | 192
	stored, _ := keyset.Read(r, nil)  // expect: key | decrypt |
	unknown, _ := aead.New(stored)  // expect: aead | |
	unknown.Encrypt(data, nil)  // expect: aead | encrypt |
	envelope := aead.NewKMSEnvelopeAEAD2(aead.AES128GCMKeyTemplate(), nil)  // expect: AES-128-GCM | | 128, AES-128-GCM | | 128
	envelope.Encrypt(data, nil)  // expect: AES-128-GCM | encrypt | 128
	tokens, _ := keyset.NewHandle(jwt.HS384Template())  // expect: key (HMAC-SHA-384) | generate-key |, HMAC-SHA-384 | |
	mac, _ := jwt.NewMAC(tokens)  // expect: HMAC-SHA-384 | |
	mac.ComputeMACAndEncode(nil)  // expect: HMAC-SHA-384 | authenticate |
}

func Arguments(key []byte) {
	aeadsubtle.ValidateAESKeySize(16)  // expect: AES-128 | validate | 128
	aeadsubtle.ValidateAESKeySize(20)  // expect: AES | validate |
	jwthmac.NewParameters(32, jwthmac.IgnoredKID, jwthmac.HS512)  // expect: HMAC-SHA-512 | |, library | |, HMAC-SHA-512 | |
	rsassapkcs1.NewParameters(2048, rsassapkcs1.SHA256, 65537, rsassapkcs1.VariantTink)  // expect: RSASSA-PKCS1-2048-SHA-256 | | 112, SHA-256 | |, library | |
	subtle.GetHashFunc("SHA1")  // expect: SHA-1 | |
	subtle.GetHashFunc("SHA-1")  // expect: hash | |
	subtle.GetCurve("NIST_P384")  // expect: domain parameters (P-384) | | 192
	signaturesubtle.NewECDSASigner("SHA512", "NIST_P521", "DER", key)  // expect: ECDSA-P-521-SHA-512 | sign | 256
	streamingsubtle.NewAESCTRHMAC(key, "SHA256", 32, "SHA512", 32, 4096, 0)  // expect: AES-256-CTR-HMAC-SHA-512 | | 256
	registry.Primitive("type.googleapis.com/google.crypto.tink.AesSivKey", key)  // expect: AES-SIV | |
	cipher, _ := aeadsubtle.NewAESCTR(key, 16)  // expect: AES-CTR | |
	tag, _ := macsubtle.NewHMAC("SHA256", key, 16)  // expect: HMAC-SHA-256 | authenticate |
	sealed, _ := aeadsubtle.NewEncryptThenAuthenticate(cipher, tag, 16)  // expect: AES-CTR-HMAC-SHA-256 | |
	sealed.Encrypt(key, nil)  // expect: AES-CTR-HMAC-SHA-256 | encrypt |
	aessiv.NewParameters(32, aessiv.VariantTink)  // expect: AES-128-SIV | | 128, library | |
}
