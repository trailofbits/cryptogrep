package fixtures

import (
	"github.com/google/tink/go/aead"
	"github.com/google/tink/go/keyset"
	registry "github.com/tink-crypto/tink-go/v2/core/registry"
	"github.com/tink-crypto/tink-go-awskms/v2/integration/awskms"
)

func Tink() {
	handle, _ := keyset.NewHandle(aead.AES256GCMKeyTemplate())  // expect: library/Tink, algorithm/symmetric/block-cipher/AES
	primitive, _ := aead.New(handle)  // expect: library/Tink
	registry.NewKey(nil)  // expect: library/Tink
	awskms.NewClient("aws-kms://")  // expect: library/Tink
}
