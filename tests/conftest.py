from __future__ import annotations

import io
import os
from collections.abc import Iterator

import pytest
from loguru import logger


@pytest.fixture(autouse=True)
def _clean_log_state(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Isolates tests from the developer's `$LOG_LEVEL` and from loguru
    handlers left behind by `log.init()` or a test's own `logger.add()`."""
    monkeypatch.delenv("LOG_LEVEL", raising=False)
    yield
    logger.remove()


@pytest.fixture(autouse=True)
def _isolated_git(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    Isolates every git process a test starts, directly or through the code
    under test, from the developer's git configuration and environment: no
    inherited `GIT_*` variables, no global or system config (which may
    rewrite URLs or sign commits), unsigned commits by a fixed author.
    """
    for name in os.environ:
        if name.startswith("GIT_"):
            monkeypatch.delenv(name)
    settings = {
        "commit.gpgsign": "false",
        "tag.gpgsign": "false",
        "user.name": "t",
        "user.email": "t@t",
    }
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.setenv("GIT_CONFIG_COUNT", str(len(settings)))
    for index, (key, value) in enumerate(settings.items()):
        monkeypatch.setenv(f"GIT_CONFIG_KEY_{index}", key)
        monkeypatch.setenv(f"GIT_CONFIG_VALUE_{index}", value)


@pytest.fixture
def log_sink() -> io.StringIO:
    """A `StringIO` that receives every log line, including TRACE and DEBUG."""
    sink = io.StringIO()
    logger.add(sink, level="TRACE")
    return sink
