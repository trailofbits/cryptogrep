import hashlib
import json
import os
import re
import subprocess
import sys
import zipfile
from pathlib import Path

COMMON = Path(__file__).parent.parent / "scripts" / "catalogs" / "common.sh"


def git(repository: Path, *arguments: str) -> None:
    subprocess.run(
        ["git", "-C", str(repository), *arguments], check=True, capture_output=True
    )


def repository(src: Path) -> Path:
    path = src / "lib"
    path.mkdir()
    git(path, "init", "-q")
    return path


def commit(repository: Path, *tags: str) -> None:
    identity = ["-c", "user.name=t", "-c", "user.email=t@example.com"]
    git(repository, *identity, "commit", "-q", "--allow-empty", "-m", "commit")
    for tag in tags:
        git(repository, "tag", tag)


def checkout(src: Path, tag: str) -> subprocess.CompletedProcess[str]:
    """Runs common.sh's `checkout` of the clone `src/lib` at `tag`."""
    script = (
        "set -eu\ntmp=$(mktemp -d)\ntrap 'rm -rf \"$tmp\"' EXIT\n"
        f'. "{COMMON}"\ncheckout unused {tag} lib\n'
    )
    return subprocess.run(
        ["sh", "-c", script],
        env={**os.environ, "SRC": str(src)},
        capture_output=True,
        text=True,
    )


def test_checkout_accepts_any_tag_of_the_commit(tmp_path: Path) -> None:
    # Monorepos tag several modules on one commit.
    commit(repository(tmp_path), "a/v1.0.0", "b/v2.0.0")
    for tag in ("a/v1.0.0", "b/v2.0.0"):
        result = checkout(tmp_path, tag)
        assert result.returncode == 0, result.stderr


def test_checkout_rejects_another_commit(tmp_path: Path) -> None:
    lib = repository(tmp_path)
    commit(lib, "v1")
    commit(lib, "v2")
    assert checkout(tmp_path, "v2").returncode == 0
    assert checkout(tmp_path, "v1").returncode != 0


def test_checkouts_make_a_relative_src_absolute(tmp_path: Path) -> None:
    # Recipes link files of the checkout from elsewhere, so a relative SRC
    # would make broken links.
    lib = repository(tmp_path)
    commit(lib, "v1")
    sha = subprocess.run(
        ["git", "-C", str(lib), "rev-parse", "HEAD"], capture_output=True, text=True
    ).stdout.strip()
    for call in ("checkout unused v1 lib", f"checkout_commit unused {sha} lib"):
        script = (
            "set -eu\ntmp=$(mktemp -d)\ntrap 'rm -rf \"$tmp\"' EXIT\n"
            f'. "{COMMON}"\n{call}\necho "$src"\n'
        )
        result = subprocess.run(
            ["sh", "-c", script],
            env={**os.environ, "SRC": "."},
            cwd=tmp_path,
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0, result.stderr
        assert result.stdout.strip() == str(tmp_path.resolve())


def test_recipes_replace_catalogs_only_after_a_build() -> None:
    # A recipe writes its catalogs to $tmp and moves them into place when
    # every build has succeeded, so a failed build leaves them as they were.
    for recipe in COMMON.parent.glob("*.sh"):
        text = recipe.read_text()
        assert not re.search(r">\s*\"?src/", text), recipe.name
        assert "out=src/" not in text, recipe.name


def checkout_commit(src: Path, sha: str) -> subprocess.CompletedProcess[str]:
    """Runs common.sh's `checkout_commit` of the clone `src/lib` at `sha`."""
    script = (
        "set -eu\ntmp=$(mktemp -d)\ntrap 'rm -rf \"$tmp\"' EXIT\n"
        f'. "{COMMON}"\ncheckout_commit unused {sha} lib\n'
    )
    return subprocess.run(
        ["sh", "-c", script],
        env={**os.environ, "SRC": str(src)},
        capture_output=True,
        text=True,
    )


def test_checkout_commit_rejects_another_commit(tmp_path: Path) -> None:
    lib = repository(tmp_path)
    commit(lib)
    first = subprocess.run(
        ["git", "-C", str(lib), "rev-parse", "HEAD"], capture_output=True, text=True
    ).stdout.strip()
    commit(lib)
    assert checkout_commit(tmp_path, first).returncode != 0
    git(lib, "checkout", "-q", first)
    result = checkout_commit(tmp_path, first)
    assert result.returncode == 0, result.stderr


def maven_sources(src: Path, digest: str) -> subprocess.CompletedProcess[str]:
    """
    Runs common.sh's `maven_sources` of `lib-1.0-sources.jar` in `src`, and
    lists the unpacked files.
    """
    script = (
        "set -eu\ntmp=$(mktemp -d)\ntrap 'rm -rf \"$tmp\"' EXIT\n"
        f'. "{COMMON}"\nmaven_sources org.example lib 1.0 {digest} lib\n'
        'cd "$src/lib" && find . -type f | sort\n'
    )
    return subprocess.run(
        ["sh", "-c", script],
        env={**os.environ, "SRC": str(src)},
        capture_output=True,
        text=True,
    )


def test_maven_sources_checks_the_digest(tmp_path: Path) -> None:
    jar = tmp_path / "lib-1.0-sources.jar"
    with zipfile.ZipFile(jar, "w") as archive:
        archive.writestr("org/example/A.java", "class A {}\n")
    digest = hashlib.sha256(jar.read_bytes()).hexdigest()
    result = maven_sources(tmp_path, digest)
    assert result.returncode == 0, result.stderr
    assert result.stdout == "./org/example/A.java\n"
    result = maven_sources(tmp_path, "0" * 64)
    assert result.returncode != 0
    assert result.stdout == ""


NAMES_H = """\
/*-
 * Symmetric ciphers
 * -----------------
 */
#define PROV_NAMES_AES_128_GCM "AES-128-GCM:id-aes128-GCM:2.16.840.1.101.3.4.1.6"
#define PROV_NAMES_DES_EDE3_CBC "DES-EDE3-CBC:DES3:1.2.840.113549.3.7"
#define PROV_NAMES_FOO "FOO-CBC"
/*-
 * Digests
 * -------
 */
#define PROV_NAMES_SHA2_256 "SHA2-256:SHA-256:SHA256:2.16.840.1.101.3.4.2.1"
"""


def test_openssl_names_drafts_tables(tmp_path: Path) -> None:
    files = {
        "providers/implementations/include/prov/names.h": NAMES_H,
        "include/openssl/obj_mac.h": (
            '#define SN_des_ede3_cbc "DES-EDE3-CBC"\n'
            '#define LN_des_ede3_cbc "des-ede3-cbc"\n'
        ),
        "crypto/evp/c_allc.c": 'EVP_add_cipher_alias(SN_des_ede3_cbc, "des3x");\n',
        "providers/common/capabilities.c": (
            'TLS_GROUP_ENTRY("secp256r1", "prime256v1", "EC", 22),\n'
            'TLS_GROUP_ENTRY("x25519", "X25519", "X25519", 28),\n'
        ),
        "include/openssl/tls1.h": (
            '#define TLS1_3_RFC_AES_128_GCM_SHA256 "TLS_AES_128_GCM_SHA256"\n'
        ),
    }
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    script = Path(__file__).parent.parent / "scripts" / "catalogs" / "openssl_names.py"
    result = subprocess.run(
        [sys.executable, str(script), str(tmp_path)],
        capture_output=True,
        text=True,
        check=True,
    )
    tables = json.loads(result.stdout)["tables"]
    ciphers = tables["evp-ciphers"]
    assert ciphers["case"] == "insensitive"
    des3 = {
        "algorithm": "3DES",
        "key_bits": 168,
        "mode": "cbc",
        "primitive": "block-cipher",
        "note": "UNSURE: guessed from 'DES-EDE3-CBC'",
    }
    # The long name differs from the short one only in case.
    assert {k: v for k, v in ciphers["strings"].items() if v == des3} == {
        "1.2.840.113549.3.7": des3,
        "DES-EDE3-CBC": des3,
        "DES3": des3,
        "des3x": des3,
    }
    assert ciphers["strings"]["FOO-CBC"] == {
        "note": "UNSURE: no registry match for 'FOO-CBC'"
    }
    assert tables["evp-digests"]["strings"]["SHA2-256"] == {"algorithm": "SHA-256"}
    groups = tables["tls-groups"]
    assert groups["split"] == {"separator": ":", "join": "list"}
    assert groups["strings"] == {
        "secp256r1": [{"algorithm": "ECDH", "curve": "P-256"}],
        "x25519": [{"algorithm": "X25519"}],
    }
    assert list(tables["tls13-suites"]["strings"]) == ["TLS_AES_128_GCM_SHA256"]
