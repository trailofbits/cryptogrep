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
