from __future__ import annotations

import io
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


@pytest.fixture
def log_sink() -> io.StringIO:
    """A `StringIO` that receives every log line, including TRACE and DEBUG."""
    sink = io.StringIO()
    logger.add(sink, level="TRACE")
    return sink
