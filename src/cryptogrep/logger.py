# coding: utf-8
from __future__ import unicode_literals
from typing import Any
import sys
import os

from loguru import logger


ENV_LEVEL = "LOG_LEVEL"
DEFAULT_LEVEL = "INFO"


def trace(*args):
    log("TRACE", *args)


def debug(*args):
    log("DEBUG", *args)


def info(*args: Any):
    log("INFO", *args)


def warning(*args: Any):
    log("WARNING", *args)


def error(*args: Any):
    log("ERROR", *args)


def log(level: str, *args: Any):
    message = " ".join(str(arg) for arg in args)
    for line in message.split("\n"):
        logger.log(level, line)


def init():
    logger.configure(
        handlers=[
            {
                "sink": sys.stderr,
                "level": os.getenv(ENV_LEVEL, DEFAULT_LEVEL),
                "format": "<dim>{time:YYYY-MM-DD HH:mm:ss.SSS}</dim> - {level.icon} - <level>{message}</level>",
            }
        ],
        levels=[
            {"name": "TRACE", "color": "<dim>", "icon": "🔎"},
            {
                "name": "DEBUG",
                "color": "<blue>",
                "icon": "🦠",
            },
            {
                "name": "INFO",
                "color": "<bold>",
                "icon": "🚀",
            },
            {
                "name": "WARNING",
                "color": "<yellow>",
                "icon": "⚡",
            },
            {
                "name": "ERROR",
                "color": "<red>",
                "icon": "💥",
            },
        ],
    )
