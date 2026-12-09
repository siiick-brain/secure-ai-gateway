"""Alembic environment.

The password comes from a secret file, never from the URL in alembic.ini or an
environment variable, so it does not end up in process listings or CI logs.
"""

from __future__ import annotations

import os
from pathlib import Path

from alembic import context
from sqlalchemy import URL, create_engine

from app.db.models import Base


def _url() -> URL:
    secret = Path(os.environ.get("PGPASSWORD_FILE", "secrets/postgres_password"))
    return URL.create(
        "postgresql+psycopg",
        username=os.environ.get("PGUSER", "gateway_owner"),
        password=secret.read_text(encoding="utf-8").strip(),
        host=os.environ.get("PGHOST", "localhost"),
        port=int(os.environ.get("PGPORT", "5432")),
        database=os.environ.get("PGDATABASE", "gateway"),
    )


def run() -> None:
    engine = create_engine(_url())
    with engine.connect() as conn:
        context.configure(connection=conn, target_metadata=Base.metadata)
        with context.begin_transaction():
            context.run_migrations()


run()
