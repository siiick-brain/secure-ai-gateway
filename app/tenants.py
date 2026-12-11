"""Tenant provisioning, run by an operator or a one-shot container.

    python -m app.tenants provision --tenant t1
    python -m app.tenants rotate-scim-token --tenant t1

provision creates the tenant's HSM digest key, so two gateway workers never race
to create it on first use. It also issues the tenant's SCIM bearer token.
rotate-scim-token replaces the token only. The token goes to stdout once; the
database keeps its SHA-256, so it cannot be shown again.
"""

import argparse
import sys

from sqlalchemy import create_engine
from sqlalchemy.pool import NullPool

from app.auth.scim_tokens import issue_token
from app.config import database_url
from app.contracts.keys import KeyProviderError
from app.crypto.hsm import HsmConfig, HsmError, HsmSession
from app.crypto.hsm_provider import DbActiveVersion, HsmKeyProvider


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.tenants")
    sub = parser.add_subparsers(dest="command", required=True)
    for name, text in (
        ("provision", "create the tenant digest key and issue its SCIM token"),
        ("rotate-scim-token", "replace the tenant's SCIM token"),
    ):
        cmd = sub.add_parser(name, help=text)
        cmd.add_argument("--tenant", required=True)
    args = parser.parse_args(argv)

    engine = create_engine(database_url(), poolclass=NullPool)
    hsm: HsmSession | None = None
    try:
        if args.command == "provision":
            hsm = HsmSession(HsmConfig.from_env())
            HsmKeyProvider(hsm, DbActiveVersion(engine)).ensure_tenant(args.tenant)
        print(issue_token(engine, args.tenant))
    except (KeyProviderError, HsmError, ValueError) as exc:
        # The class only: a library message could echo an argument.
        print(f"provisioning failed: {type(exc).__name__}", file=sys.stderr)
        return 2
    finally:
        if hsm is not None:
            hsm.close()
        engine.dispose()
    return 0


if __name__ == "__main__":
    sys.exit(main())
