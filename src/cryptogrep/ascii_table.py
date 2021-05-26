from typing import List, Optional, Any
from enum import Enum

from .color import Color

from . import error


class Alignment(Enum):
    LEFT = (0,)
    RIGHT = (1,)
    CENTER = (2,)


class AsciiTable:

    MARGIN = 0
    PADDING = 1

    def __init__(
        self,
        titles: Optional[List[str]] = None,
        title_color: Optional[Color] = None,
        title_alignments: Optional[List[Alignment]] = None,
        min_widths: Optional[List[int]] = None,
        row_alignments: Optional[List[Alignment]] = None,
    ):
        self.titles = (titles, title_color, title_alignments)
        self.min_widths = min_widths
        self.alignments = row_alignments
        self.rows = list()

    def __str__(self):
        self.ensure_widths()
        result = self.horizontal_line + "\n"
        # Layout column titles.
        cells, color, alignments = self.titles
        if cells is not None:
            result += self.layout_row(cells, color=color, alignments=alignments) + "\n"
            result += self.horizontal_line + "\n"
        # Layout table rows.
        for cells, color, icon in self.rows:
            result += self.layout_row(cells, color=color, icon=icon) + "\n"
        if self.rows:
            result += self.horizontal_line
        return result

    def ensure_widths(self):
        # Ensure that column widths and alignments are specified, and consistent.
        if self.min_widths is None:
            self.min_widths = self.nof_columns * [0]
        if self.alignments is None:
            self.alignments = self.nof_columns * [Alignment.LEFT]
        if len(self.min_widths) != len(self.alignments):
            raise error.AsciiTableError(
                "inconsistent number of columns for column widths and column alignments specified"
            )
        if self.titles[0] is not None and len(self.min_widths) != len(self.titles[0]):
            raise error.AsciiTableError(
                "inconsistent number of columns for column widths and column titles specified"
            )
        if self.titles[2] is not None and len(self.min_widths) != len(self.titles[2]):
            raise error.AsciiTableError(
                "inconsistent number of columns for column widths and column alignments specified"
            )

    @property
    def nof_rows(self):
        return len(self.rows)

    @property
    def nof_columns(self):
        if self.titles[0] is None:
            if self.alignments is None:
                if self.min_widths is None:
                    raise error.AsciiTableError("ascii table width is not known")
                else:
                    return len(self.min_widths)
            else:
                return len(self.alignments)
        else:
            return len(self.titles[0])

    @property
    def total_width(self):
        return (
            sum(self.get_column_width(col) for col in range(self.nof_columns))
            + 2 * AsciiTable.PADDING * self.nof_columns
            + self.nof_columns
            + 1
        )

    @property
    def horizontal_line(self):
        return "+" + (self.total_width - 2) * "-" + "+"

    @property
    def column_widths(self) -> List[int]:
        return [self.get_column_width(index) for index in range(self.nof_columns)]

    def get_column_width(self, column: int):
        if self.rows:
            row_width = max(len(str(row[0][column])) for row in self.rows)
        else:
            row_width = 0
        return max(self.min_widths[column], row_width)

    def with_titles(
        self,
        cells: List[str],
        color: Optional[Color] = None,
        alignments: Optional[List[Alignment]] = None,
    ) -> Any:
        self.titles = (cells, color, alignments)
        return self

    def with_widths(self, min_widths: List[int]) -> Any:
        self.min_widths = min_widths
        return self

    def with_alignments(self, alignments: List[Alignment]) -> Any:
        self.alignments = alignments
        return self

    def add_row(
        self,
        cells: List[Any],
        color: Optional[Color] = None,
        icon: Optional[str] = None,
    ) -> Any:
        self.rows.append((cells, color, icon))
        return self

    def layout_row(
        self,
        cells: List[Any],
        color: Optional[Color] = None,
        icon: Optional[str] = None,
        alignments: Optional[List[Alignment]] = None,
    ) -> str:
        # If column alignments are not specified we use the default.
        if alignments is None:
            alignments = self.alignments
        if len(cells) < self.nof_columns or len(alignments) < self.nof_columns:
            raise error.AsciiTableError(
                "failed to layout invalid ascii table row (row is too short)"
            )
        if len(cells) > self.nof_columns or len(alignments) > self.nof_columns:
            raise error.AsciiTableError(
                "failed to layout invalid ascii table row (row is too long)"
            )

        result = "|"
        for column, cell in enumerate(cells):
            cell = str(cell)
            result += AsciiTable.PADDING * " "
            padding = max(self.get_column_width(column) - len(cell), 0)
            # We need to apply padding first since adding the ANSI color code
            # updates the cell string length with non-printable characters.
            if alignments[column] == Alignment.LEFT:
                padded_cell = cell + padding * " "
            elif alignments[column] == Alignment.RIGHT:
                padded_cell = padding * " " + cell
            elif alignments[column] == Alignment.CENTER:
                left_padding = (padding // 2) * " "
                right_padding = ((padding + 1) // 2) * " "
                padded_cell = left_padding + cell + right_padding
            else:
                raise error.AsciiTableError(
                    f"unknown column alignment ({alignments[column]})"
                )
            if color is not None:
                padded_cell = color(padded_cell)
            result += padded_cell + AsciiTable.PADDING * " " + "|"
        if icon is not None:
            result += " " + icon
        return result
