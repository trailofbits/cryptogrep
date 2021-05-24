from typing import List
from pathlib import Path
from abc import ABC, abstractmethod

import sys
import tree_sitter

from . import error
from . import logger


def get_root_dir() -> Path:
    """
    Returns the absolute path to the module root directory.
    """
    return Path(__file__).parent.absolute()


def get_library_extension() -> str:
    if sys.platform == "linux":
        return "so"
    elif sys.platform == "win32":
        return "lib"
    elif sys.platform == "darwin":
        return "dylib"
    else:
        raise OSError(f"unsupported platform ({sys.platform})")


def get_tree_sitter_path() -> Path:
    build_dir = get_root_dir() / "build"
    if not build_dir.exists():
        build_dir.mkdir()
    return build_dir / ".".join(["tree-sitter", get_library_extension()])


def get_available_languages() -> List[Path]:
    """
    Returns a list of languages with corresponding tree-sitter parsers under
    the tree-sitter directory.
    """
    source_dir = (get_root_dir() / "tree_sitter").absolute()
    return list(source_dir.glob("tree-sitter-*"))


def build_languages(*args: List[Path]):
    languages = args if args else get_available_languages()
    if not languages:
        raise error.LanguageError("no language parsers available")
    logger.info(
        "building tree-sitter parser(s) for",
        ", ".join(str(lang.name) for lang in languages),
    )
    try:
        tree_sitter.Language.build_library(
            str(get_tree_sitter_path()), [str(lang) for lang in languages]
        )
    except FileNotFoundError:
        raise error.LanguageError(
            "could not find tree-sitter parsers (try 'git submodule update --init')"
        )


def get_tree_sitter_library():
    library_path = get_tree_sitter_path()
    if not library_path.is_file():
        build_languages()
    return library_path


class Parser(ABC):
    def __init__(self, language: tree_sitter.Language):
        self.language = language
        self.parser = tree_sitter.Parser()
        self.parser.set_language(self.language)

    def parse_bytes(self, source_bytes: bytes) -> tree_sitter.Tree:
        return self.parser.parse(source_bytes)

    def query_tree(self, tree: tree_sitter.Tree, query_str: str):
        query = self.language.query(query_str)
        return [capture[0] for capture in query.captures(tree.root_node)]

    @abstractmethod
    def get_imported_modules(self, tree: tree_sitter.Tree) -> List[tree_sitter.Node]:
        """
        Returns a list of all parse tree nodes corresponding to module/header imports/includes.
        """
        raise NotImplementedError("must be implemented by all concrete subclasses")

    @abstractmethod
    def get_function_definitions(
        self, tree: tree_sitter.Tree
    ) -> List[tree_sitter.Node]:
        """
        Returns a list of all parse tree nodes corresponding to function definitions.
        """
        raise NotImplementedError("must be implemented by all concrete subclasses")

    @abstractmethod
    def get_method_definitions(self, tree: tree_sitter.Tree) -> List[tree_sitter.Node]:
        """
        Returns a list of all parse tree nodes corresponding to method definitions.
        """
        raise NotImplementedError("must be implemented by all concrete subclasses")

    @abstractmethod
    def get_function_calls(self, tree: tree_sitter.Tree) -> List[tree_sitter.Node]:
        """
        Returns a list of all parse tree nodes corresponding to function calls.
        """
        raise NotImplementedError("must be implemented by all concrete subclasses")

    @abstractmethod
    def get_method_calls(self, tree: tree_sitter.Tree) -> List[tree_sitter.Node]:
        """
        Returns a list of all parse tree nodes corresponding to method calls.
        """
        raise NotImplementedError("must be implemented by all concrete subclasses")


class GoParser(Parser):
    def __init__(self):
        super().__init__(tree_sitter.Language(str(get_tree_sitter_library()), "go"))

    def get_package_name(self, tree: tree_sitter.Tree) -> str:
        nodes = self.query_tree(
            tree,
            """
            (package_clause (package_identifier) @package_name)
        """,
        )
        if len(nodes) == 1:
            return nodes[0]
        else:
            raise error.LanguageError("failed to parse package name")

    def get_imported_modules(self, tree: tree_sitter.Tree) -> List[tree_sitter.Node]:
        return self.query_tree(
            tree,
            """
            (import_spec
                path: (_) @name_or_path)
        """,
        )

    def get_function_definitions(
        self, tree: tree_sitter.Tree
    ) -> List[tree_sitter.Node]:
        return self.query_tree(
            tree,
            """
            (function_declaration
              name: (identifier) @function_name)
        """,
        )

    def get_method_definitions(self, tree: tree_sitter.Tree) -> List[tree_sitter.Node]:
        return self.query_tree(
            tree,
            """
            (method_declaration
                receiver: (parameter_list (
                    parameter_declaration name: (identifier)
                    type: (type_identifier) @class_name
                ))
                name: (field_identifier) @method_name
            )
        """,
        )

    def get_function_calls(self, tree: tree_sitter.Tree) -> List[tree_sitter.Node]:
        return self.query_tree(
            tree,
            """
            (call_expression
                function: (_) @function_name)
        """,
        )

    def get_method_calls(self, tree: tree_sitter.Tree) -> List[tree_sitter.Node]:
        return self.query_tree(
            tree,
            """
            (call_expression
                function: (selector_expression
                    operand: (identifier) @class_name
                    field: (field_identifier) @method_name))
        """,
        )


class CppParser(Parser):
    def __init__(self):
        super().__init__(tree_sitter.Language(str(get_tree_sitter_library()), "cpp"))

    def get_imported_modules(self, tree: tree_sitter.Tree) -> List[tree_sitter.Node]:
        return self.query_tree(
            tree,
            """
            (preproc_include
                path: (_) @header_name)
        """,
        )

    def get_function_definitions(
        self, tree: tree_sitter.Tree
    ) -> List[tree_sitter.Node]:
        return self.query_tree(
            tree,
            """
            (function_declarator
                declarator: (identifier) @function_name)
        """,
        )

    def get_method_definitions(self, _: tree_sitter.Tree) -> List[tree_sitter.Node]:
        raise NotImplementedError("must be implemented by all concrete subclasses")

    def get_function_calls(self, tree: tree_sitter.Tree) -> List[tree_sitter.Node]:
        return self.query_tree(
            tree,
            """
            (call_expression
                function: (identifier) @function_name)
        """,
        )

    def get_method_calls(self, _: tree_sitter.Tree) -> List[tree_sitter.Node]:
        raise NotImplementedError("must be implemented by all concrete subclasses")
