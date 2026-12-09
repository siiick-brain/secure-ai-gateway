"""Keeps every log line the test process emits, so the plaintext scan can
search the gateway's logs the way an operator would see them."""

from __future__ import annotations

import logging
import threading


class _Capture(logging.Handler):
    def __init__(self) -> None:
        super().__init__(level=logging.DEBUG)
        self.lines: list[str] = []
        self._guard = threading.Lock()

    def emit(self, record: logging.LogRecord) -> None:
        try:
            line = record.getMessage()
        except (TypeError, ValueError):
            line = str(record.msg)
        if record.exc_info and record.exc_info[1] is not None:
            line += f"\n{record.exc_info[1]!r}"
        with self._guard:
            self.lines.append(line)


_handler: _Capture | None = None
_install_lock = threading.Lock()


def install() -> None:
    global _handler
    with _install_lock:
        if _handler is not None:
            return
        _handler = _Capture()
        root = logging.getLogger()
        root.addHandler(_handler)
        root.setLevel(min(root.level, logging.INFO))
        # SQL statements are covered by the database scan; logging each one
        # would only slow the suite down.
        logging.getLogger("sqlalchemy").setLevel(logging.WARNING)


def lines() -> list[str]:
    if _handler is None:
        return []
    with _handler._guard:
        return list(_handler.lines)
