from __future__ import annotations
from typing import List

import re


# A default deny list.
#
# TODO: This should probably live somewhere else.
DEFAULT_DENY_LIST = [
    # Hash functions
    "md2",
    "md4",
    "md5",
    "ripemd",
    "sha1",
    "whirlpool",
    "streebog",
    # Symmetric ciphers
    "arcfour",
    "blowfish",
    "cast",
    "camellia",
    "des",
    "idea",
    "kasumi",
    "magma",
    "rc2",
    "rc4",
    "tdea",
]


class KeywordList:
    def __init__(self, keywords: List[str]):
        self._regex = re.compile(
            "|".join([keyword for keyword in keywords]), flags=re.ASCII | re.IGNORECASE
        )

    def __contains__(self, value) -> bool:
        return self._regex.search(value) is not None

    @staticmethod
    def get_default_deny_list() -> KeywordList:
        """
        Returns a sensible default deny list.
        """
        return KeywordList(DEFAULT_DENY_LIST)
