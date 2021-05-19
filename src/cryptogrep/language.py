from __future__ import annotations
from typing import List
from enum import Enum

from . import error
from . import logger


class Language(str, Enum):
    """
    An enum reporesenting the set of supported languages.
    """

    UNKNOWN = "unknown"
    PYTHON = "python"
    RUST = "rust"
    JAVA = "java"
    CPP = "cpp"
    GO = "go"

    @property
    def file_extensions(self):
        if self == Language.PYTHON:
            return ["py"]
        elif self == Language.RUST:
            return ["rs"]
        elif self == Language.JAVA:
            return ["java"]
        elif self == Language.CPP:
            return ["h", "hh", "hpp", "hxx", "h++", "c", "cc", "cpp", "cxx", "c++"]
        elif self == Language.GO:
            return ["go"]
        elif self == Language.UNKNOWN:
            return []
        else:
            raise error.LanguageError(f"unsupported language ({self})")

    @property
    def file_globs(self) -> List[str]:
        return [
            "*." + ext for ext in self.file_extensions
        ]

    @staticmethod
    def from_str(name: str) -> Language:
        try:
            return Language[name.upper()]
        except KeyError:
            logger.debug("unknown language ({name})")
            return Language.UNKNOWN

    @staticmethod
    def guess_language(file_extension: str) -> Language:
        for lang in Language:
            if file_extension in lang.file_extensions:
                return lang
        return Language.UNKNOWN

