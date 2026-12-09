"""Scratch databases for the identity tests.

Each test gets its own database cloned from one migrated template, so tests
never see each other's users, tokens or queue rows.
"""

from __future__ import annotations

import secrets
from collections.abc import Iterator

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.pool import NullPool

from app.config import database_url


def _autocommit(sql: str) -> None:
    eng = create_engine(database_url("postgres"), poolclass=NullPool, isolation_level="AUTOCOMMIT")
    with eng.connect() as conn:
        conn.execute(text(sql))
    eng.dispose()


@pytest.fixture(scope="session")
def _template() -> Iterator[str]:
    name = f"auth_tmpl_{secrets.token_hex(6)}"
    _autocommit(f'CREATE DATABASE "{name}"')
    cfg = Config("alembic.ini")
    cfg.attributes["url"] = database_url(name)
    command.upgrade(cfg, "head")
    yield name
    _autocommit(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')


@pytest.fixture
def engine(_template: str) -> Iterator[Engine]:
    name = f"auth_{secrets.token_hex(6)}"
    _autocommit(f'CREATE DATABASE "{name}" TEMPLATE "{_template}"')
    eng = create_engine(database_url(name), poolclass=NullPool)
    yield eng
    eng.dispose()
    _autocommit(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
