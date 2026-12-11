"""
Drafts OpenSSL's name tables for a classification file: the names that
OpenSSL's lookups by name accept (`EVP_get_cipherbyname`, `EVP_MD_fetch`,
`EVP_PKEY_CTX_new_from_name`, `SSL_CTX_set1_groups_list`, ...), read from an
OpenSSL source tree, with the facts each name selects where cryptogrep's
registry names the algorithm.

    uv run scripts/catalogs/openssl_names.py OPENSSL_SOURCE > draft.json

The names come from the providers' `PROV_NAMES_*` (every name of an
algorithm, OIDs included), the legacy aliases that `crypto/evp/c_allc.c` and
`c_alld.c` add, the long names (`LN_*`) of those short names, the TLS group
list in `providers/common/capabilities.c` and the TLS 1.3 suite names in
`include/openssl/tls1.h`. Every lookup compares names without regard to
case, so each table is `"case": "insensitive"`.

This is a drafting aid, not part of cryptogrep: facts guessed from a name
rather than found as a registry ID carry a note starting with `UNSURE:`, and
names with no guess carry only such a note. A drafter decides each one.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

from cryptogrep.registry import Registry, default_registry, normalise

NAMES_H = "providers/implementations/include/prov/names.h"
OBJ_MAC = "include/openssl/obj_mac.h"
ALIASES = ("crypto/evp/c_allc.c", "crypto/evp/c_alld.c")
CAPABILITIES = "providers/common/capabilities.c"
TLS1_H = "include/openssl/tls1.h"

# The sections of names.h and the table each one drafts.
SECTIONS = {
    "Symmetric ciphers": "evp-ciphers",
    "Digests": "evp-digests",
    "KDFs / PRFs": "evp-kdfs",
    "MACs": "evp-macs",
    "RANDs": "evp-rands",
    "Asymmetric algos": "evp-key-types",
}
CIPHER_MODES = {
    "ecb": "ecb",
    "cbc": "cbc",
    "cfb": "cfb",
    "cfb1": "cfb",
    "cfb8": "cfb",
    "ofb": "ofb",
    "ctr": "ctr",
    "gcm": "gcm",
    "ccm": "ccm",
    "xts": "xts",
    "ocb": "ocb",
    "siv": "siv",
    "wrap": "kw",
    "wrap-pad": "kwp",
}
AEAD_MODES = {"gcm", "ccm", "ocb", "siv", "gcm-siv"}
# Cipher names whose first part is not the registry's name.
CIPHERS = {
    "des-ede3": ("3DES", 168),
    "des-ede": ("3DES", 112),
    "des3": ("3DES", 168),
    "des": ("DES", 56),
    "bf": ("Blowfish", None),
    "cast5": ("CAST5", None),
    "cast": ("CAST5", None),
}
STREAM = {"RC4", "ChaCha20", "ChaCha20-Poly1305"}

Facts = dict[str, Any]


def defines(text: str, prefix: str) -> dict[str, str]:
    """The string macros `#define <prefix>X "value"` of a file."""
    pattern = re.compile(rf'#\s*define\s+({prefix}\w+)\s+"([^"]*)"')
    return {match[1]: match[2] for match in pattern.finditer(text)}


def sections(names_h: str) -> dict[str, list[list[str]]]:
    """The names of each algorithm in each section of names.h."""
    found: dict[str, list[list[str]]] = {table: [] for table in SECTIONS.values()}
    table = None
    lines = names_h.splitlines()
    for index, line in enumerate(lines):
        if re.match(r"^ \* -{3,}", line):
            heading = lines[index - 1].removeprefix(" * ").strip()
            table = SECTIONS.get(heading)
        match = re.match(r'#\s*define\s+PROV_NAMES_\w+\s+"([^"]*)"', line)
        if match and table is not None:
            found[table].append(match[1].split(":"))
    return found


def aliases(source: Path, obj_mac: dict[str, str]) -> dict[str, list[str]]:
    """Legacy aliases by the short name they stand for."""
    found: dict[str, list[str]] = {}
    pattern = re.compile(r'EVP_add_\w+_alias\((SN_\w+),\s*"([^"]*)"\)')
    for name in ALIASES:
        path = source / name
        if path.exists():
            for match in pattern.finditer(path.read_text(errors="replace")):
                if match[1] in obj_mac:
                    found.setdefault(obj_mac[match[1]], []).append(match[2])
    return found


def cipher_facts(name: str, registry: Registry) -> tuple[Facts, bool]:
    """
    The facts a cipher name selects, and whether they are exact (the name is
    a registry ID or alias) rather than parsed from its parts.
    """
    ids = registry.names()
    if (id := ids.get(normalise(name))) is not None:
        primitive = "stream-cipher" if id in STREAM else None
        facts: Facts = {"algorithm": id}
        algorithm = registry.algorithm(id)
        if "aead" in algorithm.primitives:
            primitive = "aead"
        if primitive:
            facts["primitive"] = primitive
        return facts, True
    lower = name.lower()
    mode = None
    for suffix in sorted(CIPHER_MODES, key=len, reverse=True):
        if lower.endswith(f"-{suffix}"):
            mode = CIPHER_MODES[suffix]
            lower = lower.removesuffix(f"-{suffix}")
            break
    bits = None
    if match := re.fullmatch(r"(.+)-(\d+)", lower):
        lower, bits = match[1], int(match[2])
    algorithm, fixed = CIPHERS.get(lower, (ids.get(normalise(lower)), None))
    if algorithm is None:
        return {}, False
    facts = {"algorithm": algorithm}
    if (bits or fixed) is not None:
        facts["key_bits"] = bits or fixed
    if mode is not None:
        facts["mode"] = mode
    facts["primitive"] = (
        "aead"
        if mode in AEAD_MODES
        else "stream-cipher"
        if algorithm in STREAM
        else "block-cipher"
    )
    return facts, False


def algorithm_facts(names: list[str], registry: Registry) -> tuple[Facts, bool]:
    """The algorithm one of `names` is in the registry."""
    ids = registry.names()
    for name in names:
        if (id := ids.get(normalise(name))) is not None:
            return {"algorithm": id}, True
    return {}, False


def entry(facts: Facts, exact: bool, primary: str) -> Facts:
    if not facts:
        return {"note": f"UNSURE: no registry match for '{primary}'"}
    if exact:
        return facts
    return {**facts, "note": f"UNSURE: guessed from '{primary}'"}


def group_facts(name: str, real: str, kind: str, registry: Registry) -> Facts:
    """The facts a TLS group name selects."""
    curve = registry.find_curve(real or name)
    if kind == "EC" and curve is not None:
        return {"algorithm": "ECDH", "curve": curve.id}
    if kind == "DH" and registry.has_group(real):
        return {"algorithm": "FFDH", "group": real}
    facts, exact = algorithm_facts([kind, name], registry)
    return entry(facts, exact, name)


def draft(source: Path, registry: Registry) -> dict[str, Any]:
    names_h = (source / NAMES_H).read_text(errors="replace")
    obj_mac_text = (source / OBJ_MAC).read_text(errors="replace")
    short = defines(obj_mac_text, "SN_")
    long = defines(obj_mac_text, "LN_")
    long_of = {
        short[key]: long["LN_" + key[3:]] for key in short if "LN_" + key[3:] in long
    }
    legacy = aliases(source, short)
    tables: dict[str, Any] = {}
    for table, algorithms in sections(names_h).items():
        strings: dict[str, Facts] = {}
        spellings: dict[str, str] = {}
        for names in algorithms:
            primary = names[0]
            if table == "evp-ciphers":
                facts, exact = cipher_facts(primary, registry)
            else:
                facts, exact = algorithm_facts(names, registry)
            value = entry(facts, exact, primary)
            every = list(names)
            for name in names:
                every += legacy.get(name, [])
                if name in long_of:
                    every.append(long_of[name])
            for name in every:
                # Lookups ignore case: one spelling per name.
                if name.casefold() not in spellings:
                    spellings[name.casefold()] = name
                    strings[name] = value
        if strings:
            tables[table] = {
                "case": "insensitive",
                "strings": dict(sorted(strings.items())),
            }
    groups: dict[str, Facts] = {}
    capabilities = source / CAPABILITIES
    if capabilities.exists():
        pattern = re.compile(r'TLS_GROUP_ENTRY\("([^"]*)",\s*"([^"]*)",\s*"([^"]*)"')
        for name, real, kind in pattern.findall(capabilities.read_text()):
            groups.setdefault(name, group_facts(name, real, kind, registry))
    if groups:
        tables["tls-groups"] = {
            "case": "insensitive",
            "split": {"separator": ":", "join": "list"},
            "strings": {name: [facts] for name, facts in sorted(groups.items())},
        }
    suites = defines((source / TLS1_H).read_text(errors="replace"), "TLS1_3_RFC_")
    if suites:
        tables["tls13-suites"] = {
            "case": "insensitive",
            "split": {"separator": ":", "join": "list"},
            "strings": {
                name: [{"note": "UNSURE: the suite's cipher and hash, as Go's suites"}]
                for name in sorted(suites.values())
            },
        }
    return {"tables": tables}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("source", type=Path, help="an OpenSSL source tree")
    arguments = parser.parse_args(argv)
    result = draft(arguments.source, default_registry())
    sys.stdout.write(json.dumps(result, indent=4, ensure_ascii=False) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
