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
    # Callers such as the integration suite pass a URL for a scratch database.
    url = context.config.attributes.get("url") or _url()
    engine = create_engine(url)
    with engine.connect() as conn:
        context.configure(connection=conn, target_metadata=Base.metadata)
        with context.begin_transaction():
            context.run_migrations()
    # Release pooled connections so a migrated database can serve as a template.
    engine.dispose()


run()
