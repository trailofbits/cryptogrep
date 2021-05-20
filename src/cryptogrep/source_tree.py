from functools import lru_cache
from pathlib import Path
from typing import List, Any

from .language import Language
from .evidence import Evidence, FunctionCallEvidence
from .keyword_matcher import KeywordMatcher
from .import_resolution import ImportResolution
from .source_file import SourceFile, FunctionCall

from . import logger
from . import error


class SourceTree:

    def __init__(self, path: Path, language: Language, ignore_files: str = None, ignore_keywords: str = None):
        self.path = path.resolve()
        self.language = language
        self.ignore_files = ignore_files
        self.ignore_keywords = ignore_keywords

    @property
    def root_path(self):
        """
        This is typically the root directory of the parsed library.
        If a single file is given we return the containing directory.
        """
        if self.path.is_dir():
            return self.path.resolve()
        else:
            return self.path.parent.resolve()

    def walk_tree(self):
        if self.path.is_file():
            # If the path to a single file is given we assume the user knows
            # what shes doing and attempt to parse it no matter what the file
            # extension is.
            yield self.get_source_file(self.path)
        elif self.path.is_dir():
            for glob in self.language.file_globs:
                for path in self.path.rglob(glob):
                    if self.ignore_files and path.match(self.ignore_files):
                        logger.debug(f"ignoring {path}")
                        continue
                    try:
                        yield self.get_source_file(path)
                    except FileNotFoundError:
                        logger.warning(f"failed to open '{path}'")
        else:
            raise error.SourceFileNotFound(f"failed to read '{self.path}'")

    @lru_cache
    def get_source_file(self, path: Path):
        """
        Get a SourceFile instance corresponding to the path. The result is
        cached using the functools lru_cache.
        """
        if path.is_file():
            return SourceFile.for_language(self.language, path)
        else:
            raise error.SourceFileNotFound(f"file '{path}' not found")

    def update_api_definition(self, api_def: dict, module_name: str, key: str, value: str):
        if module_name not in api_def:
            api_def[module_name] = dict()
        if key not in api_def[module_name]:
            api_def[module_name][key] = list()
        api_def[module_name][key].append(value)

    def get_api_definition(self, name: str, prefix: str, version: int) -> dict:
        """
        Returns a serialized version of the library API definition
        suitable for the crypto-parser to ingest.
        """
        api_def = dict()
        api_def["name"] = name
        api_def["version"] = version
        kw_matcher = KeywordMatcher(
            Language.UNKNOWN,
            ignore_case=True,
            ignore_keywords=self.ignore_keywords
        )
        for source_file in self.walk_tree():
            logger.trace(f"scanning {source_file.path}")
            module_name = source_file.get_module_name(self.root_path)
            for function in source_file.get_exported_functions():
                matches = kw_matcher.search(function.qualified_name)
                if matches:
                    # For keyword searches we don't care about the library and module names.
                    matches = [match[2] for match in matches]

                    # If the function name matches a cryptogrep keyword we
                    # use the corresponding keyword type to enrich the output.
                    # If it matches more types than 'generic/Crypto' we can
                    # throw these matches away.
                    while len(matches) > 1 and "generic/Crypto" in matches:
                        matches.remove("generic/Crypto")
                    for key in matches:
                        logger.trace(f"'{function.function_name}' matches keyword {key}")
                        self.update_api_definition(
                            api_def,
                            prefix + module_name,
                            key, 
                            function.qualified_name
                        )
                else:
                    key = "/".join(["library", name])
                    logger.trace(f"adding {function.function_name} to generic category {key}")
                    self.update_api_definition(
                        api_def,
                        prefix + module_name,
                        key,
                        function.qualified_name
                    )
        return api_def

    def update_api_evidence(
            self,
            api_evd: List[Any],
            function: FunctionCall,
            library_name: str,
            module_name: str,
            evidence_type: str
        ):
        """
        Add new API evidence to the list.
        """
        api_evd.append(FunctionCallEvidence(
            source_path=function.source_file.path.relative_to(self.path),
            start_point=function.start_point,
            end_point=function.end_point,
            library_name=library_name,
            module_name=module_name,
            evidence_type=evidence_type,
            matching_str=function.function_name
        ))

    def get_api_evidence(self) -> List[Evidence]:
        api_evd = list()
        kw_matcher = KeywordMatcher(
            self.language,
            ignore_case=False,
            ignore_keywords=self.ignore_keywords
        )
        import_res = ImportResolution.for_language(self.language)
        for source_file in self.walk_tree():
            logger.trace(f"scanning {source_file.get_relative_path(self.root_path)}")
            imported_modules = [
                module.normalized_name for module in
                import_res.get_imported_modules(self, source_file)
            ]
            logger.trace(f"import resolution returned {len(imported_modules)} imports:")
            for module_name in imported_modules:
                logger.trace(f"  {module_name}")
            for function in source_file.get_called_functions():
                for module_name in imported_modules:
                    for match in kw_matcher.search(function.function_name, module_name):
                        library_name, module_name, evidence_type = match
                        logger.trace(
                            f"{function.function_name} matches {evidence_type} from {module_name} ({library_name})"
                        )
                        self.update_api_evidence(
                            api_evd,
                            function,
                            library_name,
                            module_name, 
                            evidence_type
                        )
        return api_evd

