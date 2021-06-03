from typing import Tuple, List, Optional
from pathlib import Path

import re
import toml

from .language import Language

from . import error
from . import logger


class KeywordMatcher:
    def __init__(
        self,
        language: Language = Language.UNKNOWN,
        ignore_case: bool = True,
        ignore_keywords: str = None,
    ):
        self.keywords = dict()
        self.ignore_keywords = None
        self.regex_flags = re.ASCII
        if ignore_case:
            self.regex_flags |= re.IGNORECASE
        if ignore_keywords:
            self.ignore_keywords = re.compile(ignore_keywords, re.IGNORECASE)
        self.load_api_definitions(language)

    def get_root_dir(self):
        return Path(__file__).parent.absolute()

    def get_data_dir(self) -> Path:
        return self.get_root_dir() / "data"

    def get_keyword_dir(self, language: Language) -> Path:
        if language == Language.UNKNOWN:
            # If no language is specified we return the common keyword list.
            return self.get_data_dir() / "common"
        else:
            return self.get_data_dir() / language.value

    def load_api_for_module(self, api_types: dict):
        result = dict()
        for api_type, keywords in api_types.items():
            if not isinstance(keywords, list):
                raise error.KeywordMatcherError("unexpected API definition file format")
            if len(keywords) == 0:
                logger.warning(f"empty API list for API type {api_type} found")
                continue
            if self.ignore_keywords and self.ignore_keywords.search(api_type):
                logger.debug(f"ignoring API type '{api_type}'")
                continue
            logger.trace("adding regex for keywords:")
            for keyword in keywords:
                logger.trace(f"  {keyword}")
            result[api_type] = re.compile(
                "|".join(keyword for keyword in keywords), flags=self.regex_flags
            )
        return result

    def load_api_for_library(self, path: Path):
        relative_path = path.relative_to(self.get_root_dir())
        logger.debug(f"loading keywords from {relative_path}")
        keywords = toml.load(path)
        name = None
        version = None
        result = dict()
        for key in keywords:
            if key.lower() == "name":
                name = keywords[key]
            elif key.lower() == "version":
                version = keywords[key]
            else:
                if key in result:
                    raise error.KeywordMatcherError(
                        f"unexpected API definition file format ({path.name})"
                    )
                try:
                    result[key] = self.load_api_for_module(keywords[key])
                except error.KeywordMatcherError:
                    raise error.KeywordMatcherError(
                        f"unexpected API definition file format ({path.name})"
                    )
        return name, version, result

    def load_api_definitions(self, language: Language):
        keyword_dir = self.get_keyword_dir(language)
        relative_dir = keyword_dir.relative_to(self.get_root_dir())
        keyword_paths = list(keyword_dir.glob("*.toml"))
        logger.debug(
            f"loading {len(keyword_paths)} keyword list(s) from {relative_dir}"
        )
        for path in keyword_paths:
            name, version, result = self.load_api_for_library(path)
            relative_path = path.relative_to(self.get_root_dir())
            if name is None:
                raise error.KeywordMatcherError(
                    f"library name missing from {relative_path}"
                )
            if version is None:
                raise error.KeywordMatcherError(f"version missing from {relative_path}")
            if len(result) == 0:
                raise error.KeywordMatcherError(
                    f"failed to load API definitions from {relative_path}"
                )
            logger.debug(
                f"{len(result)} modules loaded from version {version} of {relative_path}"
            )
            self.keywords[name] = result

    def match(
        self, input_str: str, module_name: Optional[str] = None
    ) -> List[Tuple[str, str, str]]:
        """
        Returns a list of matches of type (library_name, module_name, api_type)
        if the regex for the given API type matches the input exactly.
        """
        matches = list()
        for library_name, keywords in self.keywords.items():
            if module_name is not None:
                if module_name in keywords:
                    for api_type, regex in keywords[module_name].items():
                        if regex.match(input_str):
                            matches.append((library_name, module_name, api_type))
            else:
                for module_name in keywords:
                    for api_type, regex in keywords[module_name].items():
                        if regex.match(input_str):
                            matches.append((library_name, module_name, api_type))
        return matches

    def search(
        self, input_str: str, module_name: Optional[str] = None
    ) -> List[Tuple[str, str, str]]:
        """
        Returns a list of matches of type (library_name, module_name, api_type)
        if the regex for the given API type matches *anywhere* in the input.
        """
        matches = list()
        for library_name, keywords in self.keywords.items():
            if module_name is not None:
                if module_name in keywords:
                    for api_type, regex in keywords[module_name].items():
                        if regex.search(input_str):
                            matches.append((library_name, module_name, api_type))
            else:
                for module_name in keywords:
                    for api_type, regex in keywords[module_name].items():
                        if regex.search(input_str):
                            matches.append((library_name, module_name, api_type))
        return matches
