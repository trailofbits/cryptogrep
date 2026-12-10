"""
One-off import of the cryptogrep 0.2 keyword files into catalog format 2.
Reads a 0.2 keyword file on stdin and writes a catalog to stdout:

    git show 2ff9205:src/cryptogrep/data/go/crypto.toml \
        | uv run python tools/migrate_catalog.py go \
        > src/cryptogrep/catalogs/go/crypto.toml

Deleted once the catalogs are generated.
"""

from __future__ import annotations

import sys
import tomllib
from collections import defaultdict

from cryptogrep.catalog import dump_catalog

# Legacy Go module keys that are not import paths.
GO_MODULE_RENAMES = {"crypto/crypto": "crypto"}

# Legacy Tink module keys were "tink/<package name>". Map each to its
# tink-go v2 import path (used as the module key) and its v1 import path.
# Both were checked against pkg.go.dev.
TINK_V1 = "github.com/google/tink/go/"
TINK_V2 = "github.com/tink-crypto/tink-go/v2/"
TINK_PACKAGES = {
    name: (TINK_V2 + path, TINK_V1 + path)
    for name, path in {
        "aead": "aead",
        "cryptofmt": "core/cryptofmt",
        "daead": "daead",
        "fakekms": "testing/fakekms",
        "hybrid": "hybrid",
        "insecurecleartextkeyset": "insecurecleartextkeyset",
        "keyset": "keyset",
        "mac": "mac",
        "noncebased": "streamingaead/subtle/noncebased",
        "prf": "prf",
        "primitiveset": "core/primitiveset",
        "random": "subtle/random",
        "registry": "core/registry",
        "signature": "signature",
        "streamingaead": "streamingaead",
        "subtle": "subtle",
        "testutil": "testutil",
    }.items()
}
# In tink-go v2 the KMS integrations moved to separate Go modules.
for name in ["awskms", "gcpkms", "hcvault"]:
    TINK_PACKAGES[name] = (
        f"github.com/tink-crypto/tink-go-{name}/v2/integration/{name}",
        f"{TINK_V1}integration/{name}",
    )


# C/C++ libraries whose umbrella header includes every module header. Code
# that includes the umbrella header (a system include, which is not followed)
# must still match symbols from every module.
UMBRELLA_HEADERS = {"libsodium": "sodium.h", "libtomcrypt": "tomcrypt.h"}


def go_module(key: str) -> tuple[str, list[str]]:
    """Returns (module key, import paths) for a legacy Go module key."""
    if key.startswith("tink/"):
        v2, v1 = TINK_PACKAGES[key.removeprefix("tink/")]
        return v2, [v2, v1]
    key = GO_MODULE_RENAMES.get(key, key)
    return key, [key]


def migrate(language: str, legacy: dict) -> str:
    modules: dict[str, dict] = {}
    for key, api_types in legacy.items():
        if key in ("name", "version"):
            continue
        if language == "go":
            module, paths = go_module(key)
            # Legacy Go keywords are "<package>.<Name>"; keep "<Name>".
            prefix = key.rsplit("/", 1)[-1] + "."
        else:
            module, paths, prefix = key, [key], ""
            if umbrella := UMBRELLA_HEADERS.get(legacy["name"]):
                paths.append(umbrella)
        symbols: dict[str, list[str]] = defaultdict(list)
        for api_type, keywords in api_types.items():
            for keyword in keywords:
                if not keyword.startswith(prefix):
                    raise ValueError(f"{key}: unexpected keyword {keyword!r}")
                symbols[keyword.removeprefix(prefix)].append(api_type)
        entry: dict = {"symbols": symbols}
        if paths != [module]:
            entry["paths"] = paths
        modules[module] = entry
    return dump_catalog(legacy["name"], modules)


def main() -> None:
    legacy = tomllib.loads(sys.stdin.read())
    sys.stdout.write(migrate(sys.argv[1], legacy))


if __name__ == "__main__":
    main()
