"""
Building Swift catalogs from symbols cut from real symbol graphs: the iOS
27.2 SDK's CryptoKit and Security (tests/symbolgraphs/).
"""

import json
import shutil
from pathlib import Path
from typing import Any

from cryptogrep.build import build_catalog
from cryptogrep.languages import load_plugin

GRAPHS = Path(__file__).parent / "symbolgraphs"


def build(tmp_path: Path, *names: str) -> dict[str, Any]:
    for name in names:
        shutil.copy(GRAPHS / name, tmp_path / name)
    result = build_catalog(load_plugin("swift"), tmp_path, "lib", "1")
    assert result.unreadable == []
    return json.loads(result.catalog)["modules"]


def test_aliases_of_arrays_and_functions_are_no_types(tmp_path: Path) -> None:
    modules = build(tmp_path, "CryptoKit.symbols.json", "Security.symbols.json")
    # `typealias AllCases = [HPKE.AEAD]`.
    assert "HPKE.AEAD.AllCases" not in modules["CryptoKit"]["symbols"]
    # `typealias SecTrustCallback = (SecTrust, SecTrustResultType) -> Void`.
    security = modules["Security"]
    assert "SecTrustCallback" not in security["symbols"]
    assert security["parameter_types"]["SecTrustEvaluateAsync"] == {
        "1": {"module": "Security", "name": "SecTrust"}
    }


def test_bases_do_not_depend_on_the_order_of_relationships(tmp_path: Path) -> None:
    # swift-symbolgraph-extract lists relationships in varying order, and
    # some of them twice.
    data = json.loads((GRAPHS / "CryptoKit.symbols.json").read_text())
    expected = build(tmp_path, "CryptoKit.symbols.json")["CryptoKit"]["types"]
    data["relationships"].reverse()
    (tmp_path / "CryptoKit.symbols.json").write_text(json.dumps(data))
    result = build_catalog(load_plugin("swift"), tmp_path, "lib", "1")
    types = json.loads(result.catalog)["modules"]["CryptoKit"]["types"]
    assert types == expected
    assert expected["P256.KeyAgreement.PrivateKey"] == [
        {"module": "CryptoKit", "name": "DiffieHellmanKeyAgreement"},
        {"module": "CryptoKit", "name": "HPKEDiffieHellmanPrivateKey"},
        {"module": "CryptoKit", "name": "HPKEDiffieHellmanPrivateKeyGeneration"},
    ]


def test_every_label_has_a_position_of_its_own(tmp_path: Path) -> None:
    module = build(tmp_path, "CryptoKit.symbols.json")["CryptoKit"]
    # `init(size:)`, `init(size:initializingWith:)`, `init(data:)`,
    # `init(copying:)`, `init(copyingWithZeroing:)`.
    assert module["parameters"]["SymmetricKey"] == [
        "size",
        "initializingWith",
        "copying",
        "copyingWithZeroing",
        "data",
    ]
    assert module["parameter_types"]["SymmetricKey"] == {
        "1": {"module": "CryptoKit", "name": "SymmetricKeySize"}
    }
    # Five inits of one label each: the first in sorted order, then the rest.
    assert module["parameters"]["P256.Signing.PrivateKey"] == [
        "compactRepresentable",
        "derRepresentation",
        "pemRepresentation",
        "rawRepresentation",
        "x963Representation",
    ]


def test_labels_do_not_depend_on_the_order_of_symbols(tmp_path: Path) -> None:
    data = json.loads((GRAPHS / "CryptoKit.symbols.json").read_text())
    expected = build(tmp_path, "CryptoKit.symbols.json")["CryptoKit"]["parameters"]
    data["symbols"].reverse()
    (tmp_path / "CryptoKit.symbols.json").write_text(json.dumps(data))
    result = build_catalog(load_plugin("swift"), tmp_path, "lib", "1")
    assert json.loads(result.catalog)["modules"]["CryptoKit"]["parameters"] == expected


def test_bases_and_parameter_types_from_an_extended_module(tmp_path: Path) -> None:
    # swift-crypto 5.2.0's CryptoExtras, which extends CryptoKit.
    module = build(
        tmp_path, "CryptoExtras.symbols.json", "CryptoExtras@CryptoKit.symbols.json"
    )["CryptoExtras"]
    assert module["types"]["SHA512256"] == [
        {"module": "CryptoKit", "name": "HashFunction"}
    ]
    assert module["types"]["AES.CMAC.MAC"] == [
        {"module": "CryptoKit", "name": "MessageAuthenticationCode"}
    ]
    key = {"module": "CryptoKit", "name": "SymmetricKey"}
    assert module["parameter_types"]["AES.CMAC"] == {"1": key}
    assert module["parameter_types"]["AES._CBC.encrypt"] == {
        "2": key,
        "3": {"module": "CryptoExtras", "name": "AES._CBC.IV"},
    }
