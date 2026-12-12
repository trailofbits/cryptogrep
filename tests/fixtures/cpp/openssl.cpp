#include <memory>
#include <openssl/evp.h>
#include <openssl/rand.h>

namespace app {
using Ctx = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;  // expect: | AEAD or block cipher or stream cipher | |, | AEAD or block cipher or stream cipher | |

class Sealer {
  Ctx ctx_{EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free};  // expect: | AEAD or block cipher or stream cipher | |, | AEAD or block cipher or stream cipher | |

 public:
  void seal(const unsigned char *k, const unsigned char *iv);
};

void Sealer::seal(const unsigned char *k, const unsigned char *iv) {
  EVP_EncryptInit_ex(ctx_.get(), EVP_aes_128_gcm(), nullptr, k, iv);  // expect: AES-128-GCM | AEAD | | 128, AES-128-GCM | AEAD or block cipher or stream cipher | encrypt | 128
  auto md = EVP_get_digestbyname("SHA256");  // expect: SHA-256 | hash | |
  auto fill = [](unsigned char *b, int n) { return RAND_bytes(b, n); };  // expect: | RNG | generate-random |
  (void)md;
  (void)fill;
}
}  // namespace app
