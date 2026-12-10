"""C5 role split: the gateway role can append to audit_log and read checkpoints,
nothing more; the checkpointer can read the chain and add checkpoints."""

from __future__ import annotations

import pytest
from sqlalchemy import Engine, text

from app.db.models import Base

pytestmark = pytest.mark.integration

APP = "gateway_app"
CHECKPOINTER = "gateway_checkpointer"
AUDIT_TABLES = {"audit_log", "audit_checkpoint"}


def _privileges(engine: Engine, role: str, table: str) -> set[str]:
    with engine.connect() as conn:
        return {
            priv
            for priv in ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE")
            if conn.execute(
                text("SELECT has_table_privilege(:role, :table, :priv)"),
                {"role": role, "table": table, "priv": priv},
            ).scalar_one()
        }


def test_gateway_role_cannot_rewrite_audit_tables(engine: Engine) -> None:
    assert _privileges(engine, APP, "audit_log") == {"SELECT", "INSERT"}
    assert _privileges(engine, APP, "audit_checkpoint") == {"SELECT"}


def test_checkpointer_role_reads_the_chain_and_adds_checkpoints(engine: Engine) -> None:
    assert _privileges(engine, CHECKPOINTER, "audit_log") == {"SELECT"}
    assert _privileges(engine, CHECKPOINTER, "audit_chain_head") == {"SELECT"}
    assert _privileges(engine, CHECKPOINTER, "audit_checkpoint") == {"SELECT", "INSERT"}
    assert _privileges(engine, CHECKPOINTER, "grants") == set()


def test_every_table_has_a_deliberate_grant(engine: Engine) -> None:
    # A new table gets no access by default; this fails until its grant is decided.
    for table in Base.metadata.tables:
        privileges = _privileges(engine, APP, table)
        if table in AUDIT_TABLES:
            continue
        assert privileges == {"SELECT", "INSERT", "UPDATE", "DELETE"}, table
    assert _privileges(engine, APP, "alembic_version") == set()


def test_gateway_role_is_refused_a_checkpoint_write(engine: Engine) -> None:
    with engine.connect() as conn, conn.begin():
        conn.execute(text(f"SET LOCAL ROLE {APP}"))
        with pytest.raises(Exception, match="permission denied"):
            conn.execute(text("DELETE FROM audit_checkpoint"))
