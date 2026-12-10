from __future__ import annotations

import os
import sys
from typing import TextIO

from loguru import logger

LEVEL_VARIABLE = "LOG_LEVEL"
DEFAULT_LEVEL = "INFO"
FORMAT = (
    "<dim>{time:YYYY-MM-DD HH:mm:ss.SSS}</dim> - "
    "{level.icon} - <level>{message}</level>"
)
LEVELS = [
    {"name": "TRACE", "color": "<dim>", "icon": "🔎"},
    {"name": "DEBUG", "color": "<blue>", "icon": "🦠"},
    {"name": "INFO", "color": "<bold>", "icon": "🚀"},
    {"name": "WARNING", "color": "<yellow>", "icon": "⚡"},
    {"name": "ERROR", "color": "<red>", "icon": "💥"},
]


class InvalidLevelError(ValueError):
    """`$LOG_LEVEL` names a level that loguru does not recognize."""


def init(sink: TextIO | None = None, colorize: bool | None = None) -> None:
    """Sends log lines to `sink` at the level named by $LOG_LEVEL (default INFO)."""
    level = os.getenv(LEVEL_VARIABLE, DEFAULT_LEVEL)
    logger.remove()
    for entry in LEVELS:
        logger.level(entry["name"], color=entry["color"], icon=entry["icon"])
    try:
        logger.add(
            sys.stderr if sink is None else sink,
            level=level,
            format=FORMAT,
            colorize=colorize,
        )
    except ValueError as e:
        names = ", ".join(entry["name"] for entry in LEVELS)
        raise InvalidLevelError(
            f"{LEVEL_VARIABLE}={level!r} is not a valid level ({names})"
        ) from e
