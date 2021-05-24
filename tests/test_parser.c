#include <stdlib.h>
#include "openssl/evp.h"


void HashFunction(unsigned char* buffer, unsigned long long len, unsigned char* digest);


void EncryptBlock(unsigned char* in, unsigned char* out, unsigned char* key) {
  return EVP_EncryptInit(ctx, cipher, key, NULL);
}


int main(int argc char** argv) {
  unsigned char in[16];
  unsigned char out[16];
  unsigned char key[16];

  EncryptBlock(in, out, key);
}
