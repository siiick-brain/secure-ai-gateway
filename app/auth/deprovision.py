"""Deprovisioning in the order C1 fixes: local revocation, then IdP logout."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from app.auth.keycloak_admin import LogoutError, SessionTerminator
from app.auth.revocation import revoke_in_session
from app.db.models import LogoutRetry, User

RETRY_BASE_SECONDS = 2
RETRY_CAP_SECONDS = 300


def retry_delay(attempts: int) -> timedelta:
    return timedelta(seconds=min(RETRY_BASE_SECONDS * 2**attempts, RETRY_CAP_SECONDS))


def deprovision_user(
    engine: Engine,
    tenant: str,
    user_id: uuid.UUID,
    sessions: SessionTerminator,
    reason: str = "scim_deactivated",
) -> None:
    """Commit the revocation first. If the Keycloak logout then fails, queue a
    retry; the committed revocation keeps the user out in the meantime."""
    with Session(engine) as session, session.begin():
        user = session.execute(
            select(User).where(User.id == user_id, User.tenant == tenant).with_for_update()
        ).scalar_one_or_none()
        if user is None:
            raise LookupError("no such user in tenant")
        revoke_in_session(session, user, reason)
        subject = user.external_id

    if subject is None:
        return
    try:
        sessions.logout(subject)
    except LogoutError as exc:
        with Session(engine) as session, session.begin():
            session.add(
                LogoutRetry(
                    tenant=tenant,
                    user_id=user_id,
                    attempts=0,
                    next_attempt_at=datetime.now(UTC) + retry_delay(0),
                    last_error_code=str(exc)[:64],
                )
            )
