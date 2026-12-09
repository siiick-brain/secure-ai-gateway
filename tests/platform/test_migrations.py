from __future__ import annotations

import pytest
from alembic import command
from sqlalchemy import URL, DateTime, create_engine, inspect
from sqlalchemy.pool import NullPool

from tests.platform.conftest import alembic_config

pytestmark = pytest.mark.integration

BEFORE_RATE_LIMITS = "5d29a38567a3"


def test_rate_limit_table_round_trips_and_matches_models(empty_db_url: URL) -> None:
    cfg = alembic_config(empty_db_url)
    command.upgrade(cfg, "head")
    # Fails if the models and the migrations disagree.
    command.check(cfg)

    eng = create_engine(empty_db_url, poolclass=NullPool)
    try:
        insp = inspect(eng)
        pk = insp.get_pk_constraint("rate_limit_windows")
        assert pk["name"] == "rate_limit_windows_pkey"
        assert pk["constrained_columns"] == ["bucket", "window_start"]
        window_start = next(
            c for c in insp.get_columns("rate_limit_windows") if c["name"] == "window_start"
        )
        assert isinstance(window_start["type"], DateTime)
        assert window_start["type"].timezone is True

        command.downgrade(cfg, BEFORE_RATE_LIMITS)
        assert "rate_limit_windows" not in inspect(eng).get_table_names()

        command.upgrade(cfg, "head")
        assert "rate_limit_windows" in inspect(eng).get_table_names()
    finally:
        eng.dispose()
