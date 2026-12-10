"""Test doubles shared by the identity tests."""

from __future__ import annotations

from sqlalchemy import Engine, select

from app.auth.keycloak_admin import LogoutError
from app.db.models import Revocation, User


class RecordingSessions:
    """Fake Keycloak logout. Records, for each call, whether the user's
    revocation was already committed and visible to another connection."""

    def __init__(self, engine: Engine, *, fail: bool = False) -> None:
        self._engine = engine
        self.fail = fail
        self.calls: list[str] = []
        self.revoked_at_call: list[bool] = []

    def logout(self, subject: str) -> None:
        with self._engine.connect() as conn:
            live = conn.execute(
                select(Revocation.id)
                .join(User, User.id == Revocation.user_id)
                .where(User.external_id == subject, Revocation.lifted_at.is_(None))
            ).first()
        self.calls.append(subject)
        self.revoked_at_call.append(live is not None)
        if self.fail:
            raise LogoutError("ConnectError")
