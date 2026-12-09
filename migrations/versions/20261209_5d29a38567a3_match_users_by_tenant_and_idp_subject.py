"""match users by tenant and IdP subject

Revision ID: 5d29a38567a3
Revises: 414280ae06f4
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "5d29a38567a3"
down_revision: str | None = "414280ae06f4"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_unique_constraint("users_tenant_external_id_key", "users", ["tenant", "external_id"])


def downgrade() -> None:
    op.drop_constraint("users_tenant_external_id_key", "users", type_="unique")
