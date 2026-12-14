"""
The facts that Android's key settings and key generators carry in the JSON
output of a scan of the Android fixture with the shipped catalogs. The
fixture's `expect:` cells show only algorithm, type, operation and bits, and
a builder chain puts every finding on its first line.
"""

import json
from functools import cache
from pathlib import Path
from typing import Any

from click.testing import CliRunner

from cryptogrep.cli import main

ANDROID = Path(__file__).parent / "fixtures" / "java" / "Android.java"
FACTS = ("algorithm", "mode", "padding", "hash", "key_bits")


@cache
def findings() -> tuple[dict[str, Any], ...]:
    result = CliRunner().invoke(main, ["scan", "--no-cache", str(ANDROID)])
    assert result.exit_code == 0, result.output
    return tuple(json.loads(result.stdout))


def facts(symbol: str) -> list[dict[str, Any]]:
    """The facts of each finding of `symbol`, in the order of the output."""
    return [
        {
            name: f["classification"][name]
            for name in FACTS
            if name in f["classification"]
        }
        for f in findings()
        if f["symbol"] == symbol
    ]


ELSEWHERE = {"unknown": "set-elsewhere"}


def test_setters_carry_their_values() -> None:
    builder = "KeyGenParameterSpec.Builder."
    assert facts(builder + "setBlockModes") == [{"algorithm": ELSEWHERE, "mode": "gcm"}]
    assert facts(builder + "setEncryptionPaddings") == [
        {"algorithm": ELSEWHERE, "padding": "none"}
    ]
    assert facts(builder + "setKeySize") == [{"algorithm": ELSEWHERE, "key_bits": 256}]
    assert facts(builder + "setSignaturePaddings") == [
        {"algorithm": ELSEWHERE, "padding": "pss"}
    ]
    assert facts("KeyProtection.Builder.setBlockModes") == [
        {"algorithm": ELSEWHERE, "mode": "gcm"}
    ]
    # One finding per digest, also from an array of them.
    assert facts(builder + "setDigests") == [
        {"algorithm": ELSEWHERE, "hash": hash}
        for hash in ("SHA-256", "SHA-512", "MD5", "SHA-256", "MD5")
    ]


def test_an_hmac_key_keeps_its_hash() -> None:
    hmac = [
        f["classification"]
        for f in findings()
        if f["symbol"] in ("KeyGenerator.getInstance", "KeyGenerator.generateKey")
        and f["classification"].get("algorithm") == "HMAC"
    ]
    assert [c["hash"] for c in hmac] == ["SHA-256", "SHA-256"]


def test_aes_keys_have_no_hash() -> None:
    aes = [
        f["classification"]
        for f in findings()
        if f["symbol"].startswith(("KeyGenerator.", "SecretKeyFactory."))
        and f["classification"].get("algorithm") == "AES"
    ]
    assert len(aes) == 6
    assert all("hash" not in c for c in aes)
