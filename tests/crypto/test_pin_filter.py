from __future__ import annotations

import logging
import secrets

import pytest

from app.crypto.hsm import PinLogFilter


def _record(msg: str, *args: object) -> logging.LogRecord:
    return logging.LogRecord("t", logging.ERROR, __file__, 1, msg, args, None)


def test_drops_records_that_contain_a_pin() -> None:
    pin = secrets.token_hex(32)
    f = PinLogFilter([pin])
    assert not f.filter(_record("login failed with %s", pin))
    assert not f.filter(_record(f"prefix{pin.upper()}suffix"))
    assert f.filter(_record("login failed"))
    assert f.filter(_record("digest %s", secrets.token_hex(32)))


def test_rejects_pins_it_cannot_match() -> None:
    with pytest.raises(ValueError):
        PinLogFilter(["not hex at all"])
