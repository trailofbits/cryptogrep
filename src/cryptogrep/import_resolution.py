from .source_file import SourceFile, ImportedModule
from .language import Language

from typing import List

from . import logger
from . import error


class ImportResolution:
    @staticmethod
    def for_language(language: Language):
        if language == Language.GO:
            return GoImportResolution()
        elif language == Language.CPP:
            return CppImportResolution()
        else:
            raise error.LanguageError("unsupported language ({tree.language})")

    def get_imported_modules(self, _, source_file: SourceFile) -> List[ImportedModule]:
        return source_file.get_imported_modules()


class GoImportResolution(ImportResolution):
    pass


class CppImportResolution(ImportResolution):
    def __init__(self):
        self.import_cache = dict()
        self.import_locks = dict()

    def is_system_module(self, module: ImportedModule) -> bool:
        return (
            len(module.module_name) > 0
            and module.module_name[0] == "<"
            and module.module_name[-1] == ">"
        )

    def get_imported_modules(
        self, source_tree, source_file: SourceFile
    ) -> List[ImportedModule]:
        """
        Attempt to resolve transitive dependencies for module imports
        by walking a local neighbourhood of the source code tree.
        """
        relative_path = source_file.get_relative_path(source_tree.root_path)
        if relative_path in self.import_cache:
            # Fast path for the case when the transitive imports are known.
            logger.trace(f"returning cached imports for {relative_path}")
            return self.import_cache[relative_path]
        if self.import_locks.get(relative_path, False):
            # This is used to avoid exhausting the stack on circular dependencies.
            logger.trace(f"already parsing imports for {relative_path}")
            local_imports = source_file.get_imported_modules()
            # logger.warning(relative_path, [m.normalized_name for m in local_imports])
            return local_imports
        self.import_locks[relative_path] = True

        logger.debug(f"resolving transitive imports for {relative_path}")
        local_imports = source_file.get_imported_modules()
        transitive_imports = list(local_imports)
        base_dir = source_file.path.parent.resolve()
        for module in local_imports:
            if self.is_system_module(module):
                continue
            module_path = (base_dir / module.normalized_name).resolve()
            try:
                module_file = source_tree.get_source_file(module_path)
                logger.trace(
                    f"recursing into transitive import {module.normalized_name}"
                )
                transitive_imports += self.get_imported_modules(
                    source_tree, module_file
                )
            except error.SourceFileNotFound:
                pass
        self.import_locks[relative_path] = False
        self.import_cache[relative_path] = transitive_imports
        return transitive_imports
