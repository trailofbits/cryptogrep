package test_parser

import (
  "common"

  "crypto/aes"
  "crypto/rand"
)

// Returns a random hash
func NewHash() common.Hash {
  var h common.Hash
  rand.Read(h[:])
  return h
}

func main() {
  block, err := aes.NewCipher(key)
}
