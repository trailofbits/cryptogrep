#include <botan/hash.h>
#include <memory>

// Catalogs list C++ functions by their qualified name, so these only match
// if the catalog has an entry for exactly that name.
void hash() {
  auto h = Botan::HashFunction::create_or_throw("SHA-256");
  auto p = std::make_unique<int>(1);
}
