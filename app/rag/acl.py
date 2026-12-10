"""The one ACL predicate shared by retrieval and the decision point rechecks.

Retrieval and recheck must agree exactly on who may read a document, so both
build their queries from these functions (C3, C4).
"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import ColumnElement, CompoundSelect, Select, and_, exists, or_, select, union

from app.auth.revocation import active_user_id_query
from app.contracts.identity import UserContext
from app.db.models import Chunk, Document, Grant, Group, GroupMember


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


def authorized_document_ids(user: UserContext, user_id: uuid.UUID) -> CompoundSelect[uuid.UUID]:
    """live_grant_condition split at its OR into a UNION.

    Same rows. With the OR the planner estimates every group grant in the tenant
    as a candidate and scans all of the tenant's chunks even for a user with one
    grant; each branch of the UNION is estimated from its own principal.
    """
    live = (Grant.tenant == user.tenant, Grant.revoked_at.is_(None))
    direct = select(Grant.document_id).where(
        *live, Grant.principal_kind == "user", Grant.principal_id == user_id
    )
    via_group = select(Grant.document_id).where(
        *live,
        Grant.principal_kind == "group",
        Grant.principal_id.in_(_member_group_ids(user, user_id)),
    )
    return union(direct, via_group)


def visible_chunks(
    user: UserContext, user_id: uuid.UUID, *columns: Any, per_row_grant_check: bool = False
) -> Select[Any]:
    """Chunks the user may read: right tenant, active revision, live grant.

    Every retrieval query starts from this select, so no plan can return a row
    that skipped the predicate. The two grant checks select the same rows and
    differ only in the plan they lead to. The default joins against the set of
    authorized documents, which suits plans that start from the grants. The per-row
    form probes the grant index for each chunk's document, which suits the HNSW
    scan: it visits chunks in distance order and must test each one cheaply.
    """
    granted: ColumnElement[bool]
    if per_row_grant_check:
        granted = exists(
            select(Grant.id).where(
                Grant.document_id == Chunk.document_id, live_grant_condition(user, user_id)
            )
        )
    else:
        granted = Chunk.document_id.in_(authorized_document_ids(user, user_id))
    return (
        select(*columns)
        .select_from(Chunk)
        .join(
            Document,
            and_(
                Document.id == Chunk.document_id,
                Document.active_revision == Chunk.revision,
            ),
        )
        .where(Chunk.tenant == user.tenant, Document.tenant == user.tenant, granted)
    )


__all__ = [
    "active_user_id_query",
    "authorized_document_ids",
    "live_grant_condition",
    "visible_chunks",
]
