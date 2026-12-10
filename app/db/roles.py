"""Enable login for the gateway and checkpointer roles, run as the table owner.

    python -m app.db.roles

The migration creates both roles NOLOGIN. This sets each password from its
secret file and turns on LOGIN, so passwords never pass through a migration or a
command line. Run it again after rotating a password file.
"""

import os
import sys

from psycopg import sql
from sqlalchemy import create_engine
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.pool import NullPool

from app.config import database_url, read_secret

ROLES = {
    "gateway_app": "GATEWAY_APP_PASSWORD_FILE",
    "gateway_checkpointer": "GATEWAY_CHECKPOINTER_PASSWORD_FILE",
}


def enable_login() -> list[str]:
    engine = create_engine(database_url(), poolclass=NullPool)
    enabled = []
    try:
        with engine.begin() as conn:
            raw = conn.connection.driver_connection
            if raw is None:
                raise OSError("no driver connection")
            for role, variable in ROLES.items():
                path = os.environ.get(variable, f"/run/secrets/{role}_password")
                if not os.path.exists(path):
                    continue
                # ALTER ROLE takes no bind parameters, so the password goes in as a
                # quoted literal built by psycopg, never by string formatting.
                statement = sql.SQL("ALTER ROLE {} WITH LOGIN PASSWORD {}").format(
                    sql.Identifier(role), sql.Literal(read_secret(path))
                )
                raw.execute(statement)
                enabled.append(role)
    finally:
        engine.dispose()
    return enabled


def main() -> int:
    try:
        enabled = enable_login()
    except (SQLAlchemyError, OSError) as exc:
        print(f"role setup failed: {type(exc).__name__}", file=sys.stderr)
        return 2
    print(f"login enabled for {', '.join(enabled) or 'no roles'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
