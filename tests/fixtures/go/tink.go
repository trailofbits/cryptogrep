package fixtures

import (
	"github.com/google/tink/go/aead"
	"github.com/google/tink/go/keyset"
	registry "github.com/tink-crypto/tink-go/v2/core/registry"
	"github.com/tink-crypto/tink-go-awskms/v2/integration/awskms"
)

func Tink() {
	handle, _ := keyset.NewHandle(aead.AES256GCMKeyTemplate())  // expect: key | generate-key |, AES-256-GCM | | 256
	primitive, _ := aead.New(handle)  // expect: aead | | unknown
	registry.NewKey(nil)  // expect: key | generate-key |
	awskms.NewClient("aws-kms://")  // expect: library | |
}
