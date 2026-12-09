"""Grant changes and the decision point recheck (C1, C3)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import Engine, select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.contracts.identity import DecisionPoint, Recheck, UserContext
from app.db.models import Grant
from app.rag.acl import active_user_id_query, live_grant_condition


def grant(
    engine: Engine, tenant: str, document_id: uuid.UUID, kind: str, principal: uuid.UUID
) -> None:
    with Session(engine) as session, session.begin():
        session.add(
            Grant(
                tenant=tenant, document_id=document_id, principal_kind=kind, principal_id=principal
            )
        )


def revoke_grant(
    engine: Engine, tenant: str, document_id: uuid.UUID, kind: str, principal: uuid.UUID
) -> None:
    with Session(engine) as session, session.begin():
        session.execute(
            update(Grant)
            .where(
                Grant.tenant == tenant,
                Grant.document_id == document_id,
                Grant.principal_kind == kind,
                Grant.principal_id == principal,
                Grant.revoked_at.is_(None),
            )
            .values(revoked_at=datetime.now(UTC))
        )


class PgAuthorizer:
    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    def recheck(
        self, user: UserContext, document_ids: frozenset[str], point: DecisionPoint
    ) -> Recheck:
        try:
            with self._engine.connect() as conn:
                user_id = conn.execute(active_user_id_query(user)).scalar_one_or_none()
                if user_id is None:
                    return Recheck.USER_REVOKED
                wanted = {uuid.UUID(d) for d in document_ids}
                granted = set(
                    conn.execute(
                        select(Grant.document_id).where(
                            live_grant_condition(user, user_id), Grant.document_id.in_(wanted)
                        )
                    ).scalars()
                )
        except SQLAlchemyError:
            return Recheck.UNKNOWN
        return Recheck.ALLOW if wanted <= granted else Recheck.GRANT_REVOKED
