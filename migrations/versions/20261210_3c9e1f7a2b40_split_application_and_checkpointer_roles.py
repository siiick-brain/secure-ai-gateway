"""split application and checkpointer roles

C5 requires that the role the gateway runs as can only INSERT and SELECT on
audit_log and cannot modify audit_checkpoint. The table owner can always grant
itself privileges back, so the gateway and the checkpointer each get their own
role and neither owns any table.

The roles are created NOLOGIN without a password. python -m app.db.roles turns on
LOGIN and sets the password from a secret file, so no credential is stored in a
migration.

Roles are cluster-wide while grants are per database. Downgrade revokes the grants
in this database and drops a role only when no other database still grants it
anything, which is the case for per-test clones of a migrated template.

Revision ID: 3c9e1f7a2b40
Revises: 7186569722cb
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "3c9e1f7a2b40"
down_revision: str | None = "7186569722cb"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APP = "gateway_app"
CHECKPOINTER = "gateway_checkpointer"

# Tables the request path, SCIM, the logout queue and key rotation write. Listed
# rather than granted with ALL TABLES so a new table gets no access by default.
APP_READ_WRITE = (
    "users",
    "groups",
    "group_members",
    "scim_credentials",
    "key_registry",
    "documents",
    "chunks",
    "grants",
    "revocations",
    "logout_retry_queue",
    "audit_chain_head",
    "rate_limit_windows",
)


def _create_role(name: str) -> None:
    op.execute(
        f"""
        DO $$
        BEGIN
            IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{name}') THEN
                CREATE ROLE {name} NOLOGIN;
            END IF;
        END
        $$
        """
    )


def upgrade() -> None:
    _create_role(APP)
    _create_role(CHECKPOINTER)
    # CONNECT comes from PUBLIC, the PostgreSQL default; only schema usage and
    # table privileges are granted here.
    for role in (APP, CHECKPOINTER):
        op.execute(f"GRANT USAGE ON SCHEMA public TO {role}")

    op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON {', '.join(APP_READ_WRITE)} TO {APP}")
    op.execute(f"GRANT SELECT, INSERT ON audit_log TO {APP}")
    op.execute(f"GRANT SELECT ON audit_checkpoint TO {APP}")

    op.execute(f"GRANT SELECT ON audit_log, audit_chain_head TO {CHECKPOINTER}")
    op.execute(f"GRANT SELECT, INSERT ON audit_checkpoint TO {CHECKPOINTER}")


def downgrade() -> None:
    for role in (APP, CHECKPOINTER):
        op.execute(f"REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {role}")
        op.execute(f"REVOKE USAGE ON SCHEMA public FROM {role}")
        op.execute(
            f"""
            DO $$
            BEGIN
                DROP ROLE IF EXISTS {role};
            EXCEPTION WHEN dependent_objects_still_exist THEN
                NULL;
            END
            $$
            """
        )
