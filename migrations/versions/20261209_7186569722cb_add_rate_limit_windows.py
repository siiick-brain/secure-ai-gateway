"""add rate limit windows

Counters live in PostgreSQL so every gateway worker enforces the same limit.
A per-process counter would let a caller multiply the limit by the worker count.

Revision ID: 7186569722cb
Revises: 5d29a38567a3
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "7186569722cb"
down_revision: str | None = "5d29a38567a3"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "rate_limit_windows",
        sa.Column("bucket", sa.String(length=64), nullable=False),
        sa.Column("window_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("hits", sa.Integer(), nullable=False),
        sa.CheckConstraint("hits > 0", name="rate_limit_windows_hits_positive"),
        sa.PrimaryKeyConstraint("bucket", "window_start", name="rate_limit_windows_pkey"),
    )


def downgrade() -> None:
    op.drop_table("rate_limit_windows")
