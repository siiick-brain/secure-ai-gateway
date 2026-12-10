"""Throwaway databases cloned from the migrated template the contract stack uses."""

from __future__ import annotations

import secrets
from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import Engine, create_engine

from app.config import database_url
from tests.contract.stack_impl import _exec_autocommit, _template_database


@contextmanager
def cloned_database(prefix: str = "rag") -> Iterator[Engine]:
    """A fresh migrated database, dropped on exit even if the body fails."""
    name = f"{prefix}_{secrets.token_hex(6)}"
    # Both names are generated here, never taken from input.
    _exec_autocommit(f'CREATE DATABASE "{name}" TEMPLATE "{_template_database()}"')
    engine = create_engine(database_url(name), pool_size=2, max_overflow=0)
    try:
        yield engine
    finally:
        engine.dispose()
        _exec_autocommit(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
