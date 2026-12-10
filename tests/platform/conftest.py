"""Throwaway databases for platform integration tests.

Same approach as tests/contract/stack_impl.py: one template migrated to head per
session, then a fresh clone per test, dropped afterwards.
"""

from __future__ import annotations

import secrets
import threading
from collections.abc import Iterator

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import URL, Engine, create_engine, text
from sqlalchemy.pool import NullPool

from app.config import database_url

_lock = threading.Lock()
_template: str | None = None


def exec_autocommit(sql: str) -> None:
    eng = create_engine(database_url("postgres"), poolclass=NullPool, isolation_level="AUTOCOMMIT")
    with eng.connect() as conn:
        conn.execute(text(sql))
    eng.dispose()


def alembic_config(url: URL) -> Config:
    cfg = Config("alembic.ini")
    cfg.attributes["url"] = url
    return cfg


def _template_database() -> str:
    global _template
    with _lock:
        if _template is None:
            name = f"ptmpl_{secrets.token_hex(6)}"
            exec_autocommit(f'CREATE DATABASE "{name}"')
            command.upgrade(alembic_config(database_url(name)), "head")
            _template = name
        return _template


@pytest.fixture(scope="session", autouse=False)
def _drop_template() -> Iterator[None]:
    yield
    if _template is not None:
        exec_autocommit(f'DROP DATABASE IF EXISTS "{_template}" WITH (FORCE)')


@pytest.fixture
def db_url(_drop_template: None) -> Iterator[URL]:
    name = f"p_{secrets.token_hex(6)}"
    exec_autocommit(f'CREATE DATABASE "{name}" TEMPLATE "{_template_database()}"')
    try:
        yield database_url(name)
    finally:
        exec_autocommit(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')


@pytest.fixture
def empty_db_url() -> Iterator[URL]:
    """An unmigrated database, for migration round trips."""
    name = f"pe_{secrets.token_hex(6)}"
    exec_autocommit(f'CREATE DATABASE "{name}"')
    try:
        yield database_url(name)
    finally:
        exec_autocommit(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')


@pytest.fixture
def engine(db_url: URL) -> Iterator[Engine]:
    eng = create_engine(db_url, poolclass=NullPool)
    yield eng
    eng.dispose()
