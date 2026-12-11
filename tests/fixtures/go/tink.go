package fixtures

import (
	"context"

	"github.com/tink-crypto/tink-go-awskms/v3/integration/awskms"
	"github.com/tink-crypto/tink-go-gcpkms/v2/integration/gcpkms"
	"github.com/tink-crypto/tink-go/v2/aead"
	registry "github.com/tink-crypto/tink-go/v2/core/registry"
	"github.com/tink-crypto/tink-go/v2/keyset"
)

func Tink() {
	handle, _ := keyset.NewHandle(aead.AES256GCMKeyTemplate())  // expect: key | generate-key |, AES-256-GCM | | 256
	primitive, _ := aead.New(handle)  // expect: aead | |
	ciphertext, _ := primitive.Encrypt([]byte("plaintext"), nil)  // expect: aead | encrypt |
	primitive.Decrypt(ciphertext, nil)  // expect: aead | decrypt |
	registry.NewKey(nil)  // expect: key | generate-key |
	awskms.NewClient(context.Background(), "aws-kms://")  // expect: library | |
	signer, _ := gcpkms.NewGRPCSigner("key", nil)  // expect: signature | sign |
	signer.Sign([]byte("message"))  // expect: signature | sign |
}
