from typing import List, Optional, Dict
from abc import ABC, abstractmethod
from collections import defaultdict
from pathlib import PurePath

from .ascii_table import AsciiTable, Alignment
from .keyword_list import KeywordList
from .evidence import Evidence
from .color import Color


class Reporter(ABC):
    def __init__(
        self,
        allow_list: Optional[List[str]] = None,
        deny_list: Optional[List[str]] = None,
    ):
        if allow_list is not None:
            self.allow_list = KeywordList(allow_list)
        else:
            # If no allow list is given, we simply ignore it below.
            self.allow_list = None
        if deny_list is not None:
            self.deny_list = KeywordList(deny_list)
        else:
            # If no deny list is given we use a sensible default.
            self.deny_list = KeywordList.get_default_deny_list()

    def is_allowed(self, evd_type: str) -> bool:
        if self.allow_list is not None and evd_type not in self.allow_list:
            return False
        elif self.deny_list is not None and evd_type in self.deny_list:
            return False
        else:
            return True

    @abstractmethod
    def get_report(self, _: List[Evidence]) -> str:
        raise NotImplementedError("must be implemented by all concrete subclasses")


class LibraryReporter(Reporter):
    def __init__(
        self,
        allow_list: Optional[List[str]] = None,
        deny_list: Optional[List[str]] = None,
    ):
        super().__init__(allow_list, deny_list)
        self.column_widths = [50, 5]

    def get_table(self, evd_types: Dict[str, int]) -> AsciiTable:
        table = (
            AsciiTable()
            .with_widths(self.column_widths)
            .with_titles(["API type", "Calls"], color=Color.YELLOW)
            .with_alignments([Alignment.LEFT, Alignment.RIGHT])
        )
        evd_items = sorted(evd_types.items(), key=lambda e: -e[1])
        for evd_type, count in evd_items:
            if self.is_allowed(evd_type):
                table.add_row([evd_type, count])
            else:
                table.add_row([evd_type, count], Color.RED, "💥")
        return table

    def get_report(self, api_evd: List[Evidence]) -> str:
        result = ""
        evd_by_lib = defaultdict(lambda: defaultdict(int))
        for evd in api_evd:
            evd_by_lib[evd.library_name][evd.evidence_type] += 1
        tables = dict()
        for lib_name, evd_types in sorted(evd_by_lib.items()):
            table = self.get_table(evd_types)
            # Keep track of column widths to get uniform tables in report.
            self.column_widths = [
                max(self.column_widths[i], table.get_column_width(i))
                for i in range(table.nof_columns)
            ]
            tables[lib_name] = table
        for table_index, (lib_name, table) in enumerate(sorted(tables.items())):
            if table_index > 0:
                result += "\n"
            result += Color.BLUE(f"\n  {lib_name}") + " (API use by library)\n"
            result += str(table.with_widths(self.column_widths))
        return result


class HotspotReporter(Reporter):

    SHORTLIST_LEN = 10

    def __init__(
        self,
        allow_list: Optional[List[str]] = None,
        deny_list: Optional[List[str]] = None,
    ):
        super().__init__(allow_list, deny_list)
        self.column_widths = [50, 5]

    def get_table(self, src_paths: Dict[str, int]) -> AsciiTable:
        table = (
            AsciiTable()
            .with_widths(self.column_widths)
            .with_titles(["Relative path", "Calls"], color=Color.YELLOW)
            .with_alignments([Alignment.LEFT, Alignment.RIGHT])
        )
        src_items = sorted(src_paths.items(), key=lambda e: -e[1])
        if HotspotReporter.SHORTLIST_LEN is not None:
            shortlist = src_items[: HotspotReporter.SHORTLIST_LEN]
        else:
            shortlist = src_items
        for src_path, count in shortlist:
            table.add_row([src_path, count])
        return table

    def get_report(self, api_evd: List[Evidence]) -> str:
        result = ""
        path_by_type = defaultdict(lambda: defaultdict(int))
        for evd in api_evd:
            relative_path = evd.source_path.relative_to(evd.root_path)  # type: ignore
            path_by_type[evd.evidence_type][relative_path] += 1
        tables = dict()
        for evd_type, src_paths in sorted(path_by_type.items()):
            table = self.get_table(src_paths)
            # Keep track of column widths to get uniform tables in report.
            self.column_widths = [
                max(self.column_widths[i], table.get_column_width(i))
                for i in range(table.nof_columns)
            ]
            tables[evd_type] = table
        for table_index, (evd_type, table) in enumerate(sorted(tables.items())):
            if table_index > 0:
                result += "\n"
            if self.is_allowed(evd_type):
                result += Color.BLUE(f"\n  {evd_type}") + " (Hotspots by API type)\n"
            else:
                result += Color.RED(f"\n  {evd_type}") + " (Hotspots by API type) 💥\n"
            result += str(table.with_widths(self.column_widths))
        return result


class ApiGlobReporter(Reporter):
    def __init__(
        self,
        api_glob: str,
        allow_list: Optional[List[str]] = None,
        deny_list: Optional[List[str]] = None,
    ):
        super().__init__(allow_list, deny_list)
        self.api_glob = api_glob
        self.column_widths = [25, 15, 15]

    def get_table(self, api_evd: List[Evidence]):
        table = (
            AsciiTable()
            .with_widths(self.column_widths)
            .with_titles(["Location", "Library", "API"], color=Color.YELLOW)
            .with_alignments([Alignment.LEFT, Alignment.LEFT, Alignment.LEFT])
        )
        for evd in sorted(
            api_evd, key=lambda e: (e.source_path, e.start_line, e.start_column)
        ):
            location = f"{evd.source_path.relative_to(evd.root_path)}"  # type: ignore
            location += f":{evd.start_line}:{evd.start_column}"
            table.add_row([location, evd.library_name, evd.matching_str])
        return table

    def get_report(self, api_evd: List[Evidence]) -> str:
        result = ""
        evd_by_type = defaultdict(list)
        for evd in api_evd:
            # Discard evidence types which do not match the given pattern.
            if not PurePath(str(evd.evidence_type)).match(self.api_glob):
                continue
            evd_by_type[evd.evidence_type].append(evd)
        tables = dict()
        for evd_type, evd_list in sorted(evd_by_type.items()):
            table = self.get_table(evd_list)
            # Keep track of column widths to get uniform tables in report.
            self.column_widths = [
                max(self.column_widths[i], table.get_column_width(i))
                for i in range(table.nof_columns)
            ]
            tables[evd_type] = table
        for table_index, (evd_type, table) in enumerate(sorted(tables.items())):
            if table_index > 0:
                result += "\n"
            if self.is_allowed(evd_type):
                result += Color.BLUE(f"\n  {evd_type}") + " (Matches by location)\n"
            else:
                result += Color.RED(f"\n  {evd_type}") + " (Matches by location) 💥\n"
            result += str(table.with_widths(self.column_widths))
        return result
