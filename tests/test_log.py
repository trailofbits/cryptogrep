import io
import re

import pytest
from loguru import logger

from cryptogrep import log


def test_log_line_format() -> None:
    sink = io.StringIO()
    log.init(sink, colorize=False)
    logger.info("parsing /src/main.go")
    logger.debug("hidden at the default level")
    assert re.fullmatch(
        r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3} - 🚀 - parsing /src/main\.go\n",
        sink.getvalue(),
    )


@pytest.mark.parametrize(
    "level, icon, style",
    [
        ("WARNING", "⚡", "\x1b[33m"),
        ("ERROR", "💥", "\x1b[31m"),
        ("INFO", "🚀", "\x1b[1m"),
    ],
)
def test_levels_have_icons_and_colors(level: str, icon: str, style: str) -> None:
    sink = io.StringIO()
    log.init(sink, colorize=True)
    logger.log(level, "message")
    line = sink.getvalue()
    assert line.startswith("\x1b[2m")  # dim timestamp
    assert f" - {icon} - " in line
    assert f"{style}message" in line


def test_log_level_variable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LOG_LEVEL", "DEBUG")
    sink = io.StringIO()
    log.init(sink, colorize=False)
    logger.debug("excluding vendor")
    assert " - 🦠 - excluding vendor" in sink.getvalue()


@pytest.mark.parametrize("level", ["SUCCESS", "CRITICAL", "VERBOSE"])
def test_init_rejects_a_level_outside_the_five_named_levels(
    monkeypatch: pytest.MonkeyPatch, level: str
) -> None:
    monkeypatch.setenv("LOG_LEVEL", level)
    with pytest.raises(log.InvalidLevelError, match=re.escape(level)):
        log.init(io.StringIO())


def test_init_is_idempotent() -> None:
    sink = io.StringIO()
    log.init(sink, colorize=False)
    log.init(sink, colorize=False)
    logger.info("message")
    assert len(sink.getvalue().splitlines()) == 1
