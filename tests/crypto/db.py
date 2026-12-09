"""A throwaway database cloned from the migrated contract template."""

from __future__ import annotations

import secrets
from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import Engine, create_engine
from sqlalchemy.pool import NullPool

from app.config import database_url


@contextmanager
def fresh_database() -> Iterator[Engine]:
    from tests.contract.stack_impl import _exec_autocommit, _template_database

    template = _template_database()
    name = f"u_{secrets.token_hex(6)}"
    _exec_autocommit(f'CREATE DATABASE "{name}" TEMPLATE "{template}"')
    engine = create_engine(database_url(name), poolclass=NullPool)
    try:
        yield engine
    finally:
        engine.dispose()
        _exec_autocommit(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
