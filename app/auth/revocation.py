"""Revocation store backed by PostgreSQL and shared by every worker (C1)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import Engine, Select, exists, select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.contracts.identity import RevocationStoreUnavailable, UserContext
from app.db.models import Revocation, User


def active_user_id_query(user: UserContext) -> Select[uuid.UUID]:
    """The gateway user id for a token subject, only if the user is active and has
    no live revocation. Unknown subjects select nothing."""
    return select(User.id).where(
        User.tenant == user.tenant,
        User.external_id == user.user_id,
        User.active.is_(True),
        ~exists().where(Revocation.user_id == User.id, Revocation.lifted_at.is_(None)),
    )


def revoke_in_session(session: Session, user: User, reason: str) -> None:
    """Mark the user inactive and add a live revocation. The caller commits; the
    commit is the moment access ends."""
    user.active = False
    user.updated_at = datetime.now(UTC)
    live = session.execute(
        select(Revocation.id).where(Revocation.user_id == user.id, Revocation.lifted_at.is_(None))
    ).first()
    if live is None:
        session.add(Revocation(tenant=user.tenant, user_id=user.id, reason=reason))


def lift_in_session(session: Session, user: User) -> None:
    """Reactivate the user and lift every live revocation. Rows are kept with
    lifted_at set so the history of who lost access and when survives."""
    now = datetime.now(UTC)
    user.active = True
    user.updated_at = now
    session.execute(
        update(Revocation)
        .where(Revocation.user_id == user.id, Revocation.lifted_at.is_(None))
        .values(lifted_at=now)
    )


class PgRevocationStore:
    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    def is_revoked(self, user: UserContext) -> bool:
        """True for a revoked, inactive or unprovisioned user. A token from the IdP
        for someone SCIM never provisioned gets no access."""
        try:
            with self._engine.connect() as conn:
                return conn.execute(active_user_id_query(user)).first() is None
        except SQLAlchemyError as exc:
            raise RevocationStoreUnavailable from exc

    def revoke(self, user_id: str, tenant: str, reason: str) -> None:
        try:
            with Session(self._engine) as session, session.begin():
                row = session.execute(
                    select(User)
                    .where(User.tenant == tenant, User.external_id == user_id)
                    .with_for_update()
                ).scalar_one_or_none()
                if row is not None:
                    revoke_in_session(session, row, reason)
        except SQLAlchemyError as exc:
            raise RevocationStoreUnavailable from exc
