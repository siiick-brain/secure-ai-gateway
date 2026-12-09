"""Retries Keycloak logouts that failed after a deprovisioning (C1 step 3).

The local revocation already keeps the user out, so this worker only cleans up
IdP sessions. A row stays locked while its logout runs; SKIP LOCKED lets several
workers share the queue without ending the same sessions twice at once.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import Engine, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.auth.deprovision import retry_delay
from app.auth.keycloak_admin import SessionTerminator
from app.db.models import LogoutRetry, User

logger = logging.getLogger(__name__)

# With the 2 s base and 5 min cap this keeps trying for roughly 45 minutes.
MAX_ATTEMPTS = 12
BATCH_LIMIT = 100


def _utcnow() -> datetime:
    return datetime.now(UTC)


def failure_code(exc: BaseException) -> str:
    """Only class names reach logs and the queue. Exception messages can carry
    the subject or an IdP response body."""
    cause = exc.__cause__
    return type(cause if cause is not None else exc).__name__[:64]


@dataclass(frozen=True)
class RunResult:
    succeeded: int = 0
    failed: int = 0
    exhausted: int = 0
    dropped: int = 0


def process_due(
    engine: Engine,
    sessions: SessionTerminator,
    *,
    now: Callable[[], datetime] = _utcnow,
    max_attempts: int = MAX_ATTEMPTS,
    limit: int = BATCH_LIMIT,
) -> RunResult:
    """Handle up to `limit` due rows, each in its own transaction so one slow or
    failing logout does not hold back the rest."""
    succeeded = failed = exhausted = dropped = 0
    for _ in range(limit):
        with Session(engine) as session, session.begin():
            row = session.execute(
                select(LogoutRetry)
                .where(LogoutRetry.completed_at.is_(None), LogoutRetry.next_attempt_at <= now())
                .order_by(LogoutRetry.next_attempt_at)
                .limit(1)
                .with_for_update(skip_locked=True)
            ).scalar_one_or_none()
            if row is None:
                break
            user = session.execute(
                select(User).where(User.id == row.user_id, User.tenant == row.tenant)
            ).scalar_one_or_none()
            # A user reactivated since the failure may have new sessions that a
            # late logout would end. Their old sessions are legitimate again too.
            if user is None or user.active or user.external_id is None:
                session.delete(row)
                dropped += 1
                continue
            try:
                sessions.logout(user.external_id)
            except Exception as exc:  # noqa: BLE001
                # Any failure, including a bug in the terminator, must count as an
                # attempt; otherwise one bad row would be retried forever.
                code = failure_code(exc)
                row.attempts += 1
                row.last_error_code = code
                if row.attempts >= max_attempts:
                    row.completed_at = now()
                    exhausted += 1
                    logger.error("logout retry abandoned after max attempts: %s", code)
                else:
                    row.next_attempt_at = now() + retry_delay(row.attempts)
                    failed += 1
                    logger.warning("logout retry failed: %s", code)
            else:
                session.delete(row)
                succeeded += 1
    return RunResult(succeeded, failed, exhausted, dropped)


def run_forever(
    engine: Engine,
    sessions: SessionTerminator,
    stop: threading.Event,
    *,
    interval_seconds: float = 1.0,
) -> None:
    """Poll until stop is set. A database outage is logged and retried on the next
    tick; the revocations it would protect are already committed."""
    while not stop.is_set():
        try:
            process_due(engine, sessions)
        except SQLAlchemyError as exc:
            logger.warning("logout worker database error: %s", failure_code(exc))
        stop.wait(interval_seconds)
