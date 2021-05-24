from typing import List

import re


class DenyList:
    def __init__(self, keywords: List[str]):
        self._regex = re.compile(
            "|".join([keyword for keyword in keywords]), flags=re.ASCII | re.IGNORECASE
        )

    def __contains__(self, value):
        return self._regex.search(value) is not None

    @staticmethod
    def get_default():
        return DenyList(
            [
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
        )
