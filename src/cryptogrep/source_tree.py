from typing import Generator, List, Dict, Any, Tuple, Optional
from functools import lru_cache
from datetime import datetime
from pathlib import Path

from .language import Language
from .caching import EvidenceCache
from .evidence import ApiType, Evidence
from .keyword_matcher import KeywordMatcher
from .import_resolution import ImportResolution
from .source_file import SourceFile, FunctionCall

from . import logger
from . import error


class SourceTree:
    def __init__(
        self,
        language: Language,
        paths: List[Path],
        ignore_files: str = None,
        ignore_keywords: str = None,
    ):
        self.language = language
        self.ignore_files = ignore_files
        self.ignore_keywords = ignore_keywords
        self.paths = [path.resolve() for path in paths]

    def walk_tree(self) -> Generator[Tuple[Path, Path], None, None]:
        """
        Returns a generator over all pairs (root path, file path) where the
        file path matches any of the language file extension globs under the
        cooresponding root path. If `ignore_files` is not `None`, any file
        matching this pattern is ignored.

        If any of the root paths given is a file, the file is returned without
        checking the name against `ignored_files` or the language file
        extension globs.

        Note that if the library contains symlinks, the generator may contain
        multiple entries for the same path.
        """
        for root_path in self.paths:
            if root_path.is_file():
                # If the path to a single file is given we assume the user knows
                # what she's doing and attempt to parse it no matter what the file
                # extension is.
                yield root_path.parent.resolve(), root_path.resolve()
            elif root_path.is_dir():
                for glob in self.language.file_globs:
                    for file_path in root_path.rglob(glob):
                        file_path = file_path.resolve()
                        if self.ignore_files and file_path.match(self.ignore_files):
                            logger.debug(f"ignoring {file_path}")
                            continue
                        if file_path.is_file():
                            yield root_path, file_path
                        else:
                            logger.warning(f"failed to open '{file_path}'")
                            continue
            else:
                raise error.SourceFileNotFound(f"failed to read '{root_path}'")

    def get_modified_time(self, path: Path) -> datetime:
        """
        Returns the modified time of the file at the given path. Raises a
        SourceFileNotFound error if the path does not correspond to a file.
        """
        if path.is_file():
            timestamp = path.stat().st_mtime
            return datetime.fromtimestamp(timestamp).replace(microsecond=0)
        else:
            raise error.SourceFileNotFound(f"file '{path}' not found")

    @lru_cache
    def get_source_file(self, path: Path):
        """
        Get a `SourceFile` instance corresponding to the path. Prefer this
        method rather than constructing your own `SourceFile` instance since
        the result is cached using `functools.lru_cache`.

        Raises a SourceFileNotFound error if the path does not correspond to a
        file.
        """
        if path.is_file():
            return SourceFile.for_language(self.language, path)
        else:
            raise error.SourceFileNotFound(f"file '{path}' not found")

    def update_api_definition(
        self, api_def: dict, module_name: str, key: str, value: str
    ):
        """
        Add `(module_name, key, value)` to the given API definition.
        """
        if module_name not in api_def:
            api_def[module_name] = dict()
        if key not in api_def[module_name]:
            api_def[module_name][key] = list()
        api_def[module_name][key].append(value)

    def get_api_definition(
        self, name: str, prefix: str, version: int
    ) -> Dict[str, Any]:
        """
        Returns a library API definition for this source tree. The result is a
        dictionary which contains the following:

          - A `name` key with the name of the library (`str`).
          - A `version` key with the version of the API definition (`int`).
          - One key for each source code module where the key is the module
            name and the value is a dictionary mapping keywords to function
            names.
        """
        api_def = dict()
        api_def["name"] = name
        api_def["version"] = version
        kw_matcher = KeywordMatcher(
            Language.UNKNOWN, ignore_case=True, ignore_keywords=self.ignore_keywords
        )
        for root_path, source_path in set(self.walk_tree()):
            logger.trace(f"scanning {source_path}")
            source_file = self.get_source_file(source_path)

            module_name = source_file.get_module_name(root_path)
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
                        logger.trace(
                            f"'{function.function_name}' matches keyword {key}"
                        )
                        self.update_api_definition(
                            api_def, prefix + module_name, key, function.qualified_name
                        )
                else:
                    key = "/".join(["library", name])
                    logger.trace(
                        f"adding {function.function_name} to generic category {key}"
                    )
                    self.update_api_definition(
                        api_def, prefix + module_name, key, function.qualified_name
                    )
        return api_def

    def update_api_evidence(
        self,
        api_evd: List[Any],
        root_path: Path,
        function: FunctionCall,
        library_name: str,
        module_name: str,
        evidence_type: str,
    ):
        """
        Add new API evidence to the list.
        """
        api_evd.append(
            Evidence(
                source_path=function.source_file.path,
                root_path=root_path,
                modified_time=function.source_file.get_modified_time(),
                start_line=function.start_point[0]
                + 1,  # Tree-sitter indices are zero-indexed.
                start_column=function.start_point[1]
                + 1,  # Tree-sitter indices are zero-indexed.
                end_line=function.end_point[0]
                + 1,  # Tree-sitter indices are zero-indexed.
                end_column=function.end_point[1]
                + 1,  # Tree-sitter indices are zero-indexed.
                end_point=function.end_point,
                library_name=library_name,
                module_name=module_name,
                evidence_type=evidence_type,
                matching_str=function.function_name,
                api_type=ApiType.FUNCTION_CALL,
            )
        )

    def get_api_evidence(self, cache_path: Optional[Path]) -> List[Evidence]:
        """
        Returns a list of API evidence instances for the current source tree.
        Each element in the list is a subclass of the `Evidence` type defined
        in `evidence.py`.
        """
        api_evd = list()
        evd_cache = EvidenceCache(path=cache_path)
        kw_matcher = KeywordMatcher(
            self.language, ignore_case=False, ignore_keywords=self.ignore_keywords
        )
        import_res = ImportResolution.for_language(self.language)
        # Convert paths to a set to ensure that there are no duplicates.
        for root_path, source_path in set(self.walk_tree()):
            # Check the cache for evidence for the given path.
            cached_at = evd_cache.get_modified_time(source_path)
            modified_at = self.get_modified_time(source_path)
            if cached_at == modified_at:
                relative_path = source_path.relative_to(root_path)
                logger.info(f"using cached evidence for {relative_path}")
                api_evd += evd_cache.get_evidence(source_path)
                continue

            # Only parse the file when we are sure we have no evidence in the cache.
            source_file = self.get_source_file(source_path)
            assert source_file.path == source_path
            source_evd = list()

            # Convert imported modules to a set to ensure that there are no duplicates.
            imported_modules = set(
                module.normalized_name
                for module in import_res.get_imported_modules(self, source_file)
            )
            for function in source_file.get_called_functions():
                # Only scan for APIs corresponding to modules from known libraries.
                for module_name in imported_modules:
                    for match in kw_matcher.match(function.function_name, module_name):
                        library_name, module_name, evidence_type = match
                        logger.trace(
                            f"{function.function_name} matches {evidence_type} from {module_name} ({library_name})"
                        )
                        self.update_api_evidence(
                            source_evd,
                            root_path,
                            function,
                            library_name,
                            module_name,
                            evidence_type,
                        )
            # Update the cached modified time here to ensure that the cache
            # contains all the evidence collected for the given path before we
            # update the cached modified time.
            evd_cache.set_evidence(source_path, source_evd)
            evd_cache.set_modified_time(source_path, modified_at)
            api_evd += source_evd
        return api_evd
