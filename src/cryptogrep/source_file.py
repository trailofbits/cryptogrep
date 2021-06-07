from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path, PurePath
from dataclasses import dataclass
from typing import List, Tuple
from datetime import datetime

import tree_sitter

from .language import Language
from .parser import Parser, GoParser, CppParser

from . import logger
from . import error


@dataclass
class ImportedModule:
    """
    A class representing an imported module/included header file.

    Note: Python dataclasses have a default __eq__ but need to implement
    __hash__ if they are going to be used as dictionary keys or set elements.
    """

    # Strip these characters to normalize the module name.
    NORMALIZE_CHARS = "\"'<>"

    source_file: SourceFile
    start_point: Tuple[int, int]
    end_point: Tuple[int, int]
    start_byte: int
    end_byte: int
    module_name: str

    def __hash__(self):
        return hash(
            (
                self.source_file,
                self.start_point,
                self.end_point,
            )
        )

    @property
    def normalized_name(self) -> str:
        normalized_name = self.module_name
        for c in ImportedModule.NORMALIZE_CHARS:
            normalized_name = normalized_name.replace(c, "")
        return normalized_name

    @staticmethod
    def from_node(source_file: SourceFile, node: tree_sitter.Node):
        return ImportedModule(
            source_file=source_file,
            start_point=node.start_point,
            end_point=node.end_point,
            start_byte=node.start_byte,
            end_byte=node.end_byte,
            module_name=source_file.get_utf8_from_node(node),
        )


@dataclass
class FunctionDefinition:
    source_file: SourceFile
    start_point: Tuple[int, int]
    end_point: Tuple[int, int]
    start_byte: int
    end_byte: int
    function_name: str
    qualified_name: str

    @staticmethod
    def from_node(
        source_file: SourceFile, node: tree_sitter.Node
    ) -> FunctionDefinition:
        return FunctionDefinition(
            source_file=source_file,
            start_point=node.start_point,
            end_point=node.end_point,
            start_byte=node.start_byte,
            end_byte=node.end_byte,
            function_name=source_file.get_utf8_from_node(node),
            qualified_name=source_file.get_qualified_name(node),
        )


@dataclass
class FunctionCall:
    source_file: SourceFile
    start_point: Tuple[int, int]
    end_point: Tuple[int, int]
    start_byte: int
    end_byte: int
    function_name: str

    @staticmethod
    def from_node(source_file: SourceFile, node: tree_sitter.Node) -> FunctionCall:
        return FunctionCall(
            source_file=source_file,
            start_point=node.start_point,
            end_point=node.end_point,
            start_byte=node.start_byte,
            end_byte=node.end_byte,
            function_name=source_file.get_utf8_from_node(node),
        )


@dataclass
class MethodDefinition:
    source_file: SourceFile
    start_point: Tuple[int, int]
    end_point: Tuple[int, int]
    start_byte: int
    end_byte: int
    class_name: str
    method_name: str

    @staticmethod
    def from_nodes(
        source_file, class_node: tree_sitter.Node, method_node: tree_sitter.Node
    ) -> MethodDefinition:
        return MethodDefinition(
            source_file=source_file,
            start_point=method_node.parent.start_point,
            end_point=method_node.parent.end_point,
            start_byte=method_node.parent.start_byte,
            end_byte=method_node.parent.end_byte,
            class_name=source_file.get_utf8_from_node(class_node),
            method_name=source_file.get_utf8_from_node(method_node),
        )

    @property
    def qualified_name(self):
        return ".".join([self.class_name, self.method_name])


@dataclass
class MethodCall:
    source_file: SourceFile
    start_point: Tuple[int, int]
    end_point: Tuple[int, int]
    start_byte: int
    end_byte: int
    this_name: str
    method_name: str

    @staticmethod
    def from_nodes(
        source_file, this_node: tree_sitter.Node, method_node: tree_sitter.Node
    ) -> MethodCall:
        return MethodCall(
            source_file=source_file,
            start_point=method_node.parent.start_point,
            end_point=method_node.parent.end_point,
            start_byte=method_node.parent.start_byte,
            end_byte=method_node.parent.end_byte,
            this_name=source_file.get_utf8_from_node(this_node),
            method_name=source_file.get_utf8_from_node(method_node),
        )


class SourceFile(ABC):
    @staticmethod
    def for_language(language: Language, path: Path) -> SourceFile:
        if language == Language.GO:
            return GoSourceFile(path)
        elif language == Language.CPP:
            return CppSourceFile(path)
        else:
            raise error.LanguageError("unsupported language ({language})")

    def __init__(self, path: Path, parser: Parser):
        self.path = path.resolve()
        self.parser = parser

        with path.open("rb") as source_file:
            self.bytes = source_file.read()
        self.tree = self.parser.parse_bytes(self.bytes)

    def __eq__(self, other):
        """
        Used by ImportedModule during import resolution.
        """
        if isinstance(other, SourceFile):
            return self.path == other.path
        else:
            return False

    def __hash__(self):
        """
        Used by ImportedModule during import resolution.
        """
        return hash(self.path)

    def get_modified_time(self) -> datetime:
        timestamp = self.path.stat().st_mtime
        return datetime.fromtimestamp(timestamp)

    def get_relative_path(self, root_path: Path) -> PurePath:
        return self.path.resolve().relative_to(root_path)

    @abstractmethod
    def get_module_name(self, root_dir: Path) -> str:
        raise NotImplementedError("must be implemented by all concrete subclasses")

    @abstractmethod
    def get_qualified_name(self, function: FunctionDefinition) -> str:
        raise NotImplementedError("must be implemented by all concrete subclasses")

    @abstractmethod
    def get_exported_functions(self):
        raise NotImplementedError("must be implemented by all concrete subclasses")

    def get_imported_modules(self) -> List[ImportedModule]:
        return [
            ImportedModule.from_node(self, node)
            for node in self.parser.get_imported_modules(self.tree)
        ]

    def get_utf8_from_node(self, node: tree_sitter.Node) -> str:
        return self.bytes[node.start_byte : node.end_byte].decode("utf-8")

    def get_defined_functions(self) -> List[FunctionDefinition]:
        return [
            FunctionDefinition.from_node(self, node)
            for node in self.parser.get_function_definitions(self.tree)
        ]

    def get_defined_methods(self) -> List[MethodDefinition]:
        nodes = self.parser.get_method_definitions(self.tree)
        return [
            MethodDefinition.from_nodes(self, class_node, method_node)
            for class_node, method_node in zip(nodes[::2], nodes[1::2])
        ]

    def get_called_functions(self) -> List[FunctionCall]:
        return [
            FunctionCall.from_node(self, node)
            for node in self.parser.get_function_calls(self.tree)
        ]

    def get_called_methods(self) -> List[MethodCall]:
        nodes = self.parser.get_method_calls(self.tree)
        return [
            MethodCall.from_nodes(self, this_node, method_node)
            for this_node, method_node in zip(nodes[::2], nodes[1::2])
        ]


class GoSourceFile(SourceFile):
    def __init__(self, path: Path):
        super().__init__(path, GoParser())
        logger.info(f"parsing {path.name} from package {self.get_package_name()}")

    def get_package_name(self) -> str:
        """
        Returns the package name for the current file.
        """
        package_name = self.parser.get_package_name(self.tree)  # type: ignore
        return self.get_utf8_from_node(package_name)

    def get_module_name(self, _: Path) -> str:
        """
        Returns the package name for the current file.
        """
        return self.get_package_name()

    def get_qualified_name(self, node: tree_sitter.Node) -> str:
        return ".".join([self.get_package_name(), self.get_utf8_from_node(node)])

    def get_exported_functions(self) -> List[FunctionDefinition]:
        return list(
            filter(lambda f: f.function_name[0].isupper(), self.get_defined_functions())
        )


class CppSourceFile(SourceFile):
    def __init__(self, path: Path):
        logger.info(f"parsing {path}")
        super().__init__(path, CppParser())

    def is_header_file(self) -> bool:
        """
        Returns true if the file is a header file.
        """
        return len(self.path.suffix) >= 2 and self.path.suffix[1].lower() == "h"

    def get_module_name(self, root_dir: Path) -> str:
        # Try to figure out the include path from the source file path and
        # library root directory.
        relative_path = self.path.relative_to(root_dir)
        for index, part in enumerate(relative_path.parts):
            if part == "include" and index + 1 < len(relative_path.parts):
                return str(Path(*relative_path.parts[index + 1 :]))
        return str(relative_path)

    def get_qualified_name(self, node: tree_sitter.Node) -> str:
        return self.get_utf8_from_node(node)

    def get_exported_functions(self) -> List[FunctionDefinition]:
        if self.is_header_file():
            return self.get_defined_functions()
        else:
            return []
