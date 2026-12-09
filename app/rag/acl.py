"""The one ACL predicate shared by retrieval and the decision point rechecks.

Retrieval and recheck must agree exactly on who may read a document, so both
build their queries from these functions (C3, C4).
"""

from __future__ import annotations

import uuid

from sqlalchemy import ColumnElement, Select, and_, or_, select

from app.auth.revocation import active_user_id_query
from app.contracts.identity import UserContext
from app.db.models import Grant, Group, GroupMember


def _member_group_ids(user: UserContext, user_id: uuid.UUID) -> Select[uuid.UUID]:
    # A group grant needs the group in the token and a current membership row, so
    # a SCIM removal acts before the token expires.
    return (
        select(Group.id)
        .join(GroupMember, GroupMember.group_id == Group.id)
        .where(
            Group.tenant == user.tenant,
            GroupMember.user_id == user_id,
            Group.display_name.in_(sorted(user.groups)),
        )
    )


def live_grant_condition(user: UserContext, user_id: uuid.UUID) -> ColumnElement[bool]:
    return and_(
        Grant.tenant == user.tenant,
        Grant.revoked_at.is_(None),
        or_(
            and_(Grant.principal_kind == "user", Grant.principal_id == user_id),
            and_(
                Grant.principal_kind == "group",
                Grant.principal_id.in_(_member_group_ids(user, user_id)),
            ),
        ),
    )


def authorized_document_ids(user: UserContext, user_id: uuid.UUID) -> Select[uuid.UUID]:
    return select(Grant.document_id).where(live_grant_condition(user, user_id))


__all__ = ["active_user_id_query", "authorized_document_ids", "live_grant_condition"]
