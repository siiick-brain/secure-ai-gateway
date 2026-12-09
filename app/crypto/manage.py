"""Key management commands, run by an operator or a one-shot container.

    python -m app.crypto.manage init
    python -m app.crypto.manage rotate
    python -m app.crypto.manage reconcile
    python -m app.crypto.manage purge --retention-days 30

Output names versions and counts only. Errors print the exception class, never
its message, because a library message could echo an argument.
"""

from __future__ import annotations

import argparse
import sys
from datetime import timedelta

from sqlalchemy import create_engine
from sqlalchemy.pool import NullPool

from app.config import database_url
from app.contracts.keys import KeyProviderError
from app.crypto.hsm import HsmConfig, HsmError, HsmSession
from app.crypto.hsm_provider import DbActiveVersion, HsmKeyProvider
from app.crypto.rotation import KeyRotator, RotationError


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.crypto.manage")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("init", help="create and register kek-v1 if the registry is empty")
    sub.add_parser("rotate", help="start or resume a KEK rotation")
    sub.add_parser("reconcile", help="register token KEKs missing from the registry")
    purge = sub.add_parser("purge", help="destroy unreferenced retired KEKs")
    purge.add_argument("--retention-days", type=int, required=True)
    args = parser.parse_args(argv)

    engine = create_engine(database_url(), poolclass=NullPool)
    hsm: HsmSession | None = None
    try:
        hsm = HsmSession(HsmConfig.from_env())
        rotator = KeyRotator(engine, HsmKeyProvider(hsm, DbActiveVersion(engine)))
        if args.command == "init":
            print(f"active version {rotator.initialize()}")
        elif args.command == "rotate":
            print(f"active version {rotator.rotate()}")
        elif args.command == "reconcile":
            print(f"registered pending versions {rotator.reconcile()}")
        else:
            purged = rotator.purge_retired(timedelta(days=args.retention_days))
            print(f"destroyed versions {purged}")
    except (KeyProviderError, HsmError, RotationError) as exc:
        print(f"key management failed: {type(exc).__name__}", file=sys.stderr)
        return 2
    finally:
        if hsm is not None:
            hsm.close()
        engine.dispose()
    return 0


if __name__ == "__main__":
    sys.exit(main())
