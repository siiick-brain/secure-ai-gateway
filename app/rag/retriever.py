"""SQL retriever with the ACL inside the query (C3, C4).

Plan (C4): count the user's eligible chunks first. A user who can read at most
EXACT_SEARCH_MAX_ELIGIBLE chunks gets an exact scan over exactly those rows. Anyone
else gets the HNSW index with iterative scans, so a selective grant filter cannot
starve the result below k rows. Both plans select from acl.visible_chunks, so
neither can return a row outside the tenant, the active revision or a live grant.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from psycopg import errors as pg_errors
from sqlalchemy import Engine, Row, and_, func, literal, select
from sqlalchemy.exc import DBAPIError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.contracts.identity import UserContext
from app.contracts.keys import KeyProvider, KeyProviderError, WrappedKey
from app.contracts.retrieval import (
    Chunk,
    DenialCause,
    Denied,
    FailureCause,
    PolicyFailure,
    RetrievalOutcome,
    Retrieved,
    ZeroHits,
)
from app.crypto.envelope import DecryptionError, chunk_aad, open_sealed
from app.db.models import Chunk as ChunkRow
from app.db.models import Document
from app.probes import Probe, no_probe
from app.rag.acl import active_user_id_query, authorized_document_ids, visible_chunks
from app.rag.embeddings import Embedder

TOP_K = 5
EXACT_SEARCH_MAX_ELIGIBLE = 5_000
HNSW_EF_SEARCH = 100
HNSW_MAX_SCAN_TUPLES = 20_000
# relaxed_order can hand back rows slightly out of distance order. Taking a few
# more than k from the index and re-sorting them keeps a late true neighbour.
ANN_OVERFETCH = 4


def _candidate_columns(vector: Sequence[float]) -> tuple[Any, ...]:
    return (
        ChunkRow.id,
        ChunkRow.document_id,
        ChunkRow.revision,
        ChunkRow.classification,
        ChunkRow.text_ct,
        Document.kek_version,
        Document.dek_wrapped,
        ChunkRow.embedding.cosine_distance(vector).label("distance"),
    )


def count_eligible(session: Session, user: UserContext, user_id: uuid.UUID, cap: int) -> int:
    """Eligible chunk count, stopping at cap + 1.

    Reads only documents and the (document_id, revision, ordinal) index on chunks,
    so it stays cheap for users who can read most of the tenant. It omits the
    chunks.tenant test that visible_chunks applies: the count only picks a plan,
    and both plans still apply the full predicate to the rows they return.
    """
    eligible = (
        select(literal(1))
        .select_from(ChunkRow)
        .join(
            Document,
            and_(
                Document.id == ChunkRow.document_id,
                Document.active_revision == ChunkRow.revision,
            ),
        )
        .where(
            Document.tenant == user.tenant,
            ChunkRow.document_id.in_(authorized_document_ids(user, user_id)),
        )
        .limit(cap + 1)
        .subquery()
    )
    return int(session.execute(select(func.count()).select_from(eligible)).scalar_one())


def exact_search(
    session: Session, user: UserContext, user_id: uuid.UUID, vector: Sequence[float], k: int
) -> Sequence[Row[Any]]:
    # A MATERIALIZED CTE is an optimisation fence: the planner cannot push the
    # ORDER BY into the HNSW index, so every eligible row is scored.
    eligible = (
        visible_chunks(user, user_id, *_candidate_columns(vector))
        .cte("eligible")
        .prefix_with("MATERIALIZED")
    )
    return session.execute(
        select(*eligible.c).order_by(eligible.c.distance, eligible.c.id).limit(k)
    ).all()


def ann_search(
    session: Session, user: UserContext, user_id: uuid.UUID, vector: Sequence[float], k: int
) -> Sequence[Row[Any]]:
    """HNSW with iterative scans. Must run inside a transaction: set_config with
    is_local = true is SET LOCAL, so the settings end with the transaction and
    never leak to the next user of a pooled connection."""
    settings = (
        ("hnsw.ef_search", str(HNSW_EF_SEARCH)),
        ("hnsw.iterative_scan", "relaxed_order"),
        ("hnsw.max_scan_tuples", str(HNSW_MAX_SCAN_TUPLES)),
        # The planner estimates a group grant from the average grants per
        # principal, so for a large cohort it expects a few hundred eligible rows,
        # walks every grant and sorts the result by distance. This path runs only
        # after the count showed more than EXACT_SEARCH_MAX_ELIGIBLE rows, so the
        # index-ordered scan is the right plan. Turning off explicit sorts for
        # this statement is how the planner is told; the outer re-sort of a few
        # rows is in every candidate plan and still runs.
        ("enable_sort", "off"),
    )
    # One round trip for all four.
    session.execute(select(*(func.set_config(name, value, True) for name, value in settings)))
    columns = _candidate_columns(vector)
    nearest = (
        visible_chunks(user, user_id, *columns, per_row_grant_check=True)
        .order_by(columns[-1])
        .limit(k * ANN_OVERFETCH)
        .cte("nearest")
        .prefix_with("MATERIALIZED")
    )
    return session.execute(
        select(*nearest.c).order_by(nearest.c.distance, nearest.c.id).limit(k)
    ).all()


def search_candidates(
    session: Session, user: UserContext, user_id: uuid.UUID, vector: Sequence[float], k: int
) -> Sequence[Row[Any]]:
    """The C4 plan. The caller owns the transaction."""
    eligible = count_eligible(session, user, user_id, EXACT_SEARCH_MAX_ELIGIBLE)
    if eligible == 0:
        return []
    if eligible <= EXACT_SEARCH_MAX_ELIGIBLE:
        return exact_search(session, user, user_id, vector, k)
    return ann_search(session, user, user_id, vector, k)


@dataclass(frozen=True, slots=True)
class _Candidate:
    chunk_id: uuid.UUID
    document_id: uuid.UUID
    revision: int
    classification: str
    text_ct: bytes
    wrapped: WrappedKey


class PgRetriever:
    def __init__(
        self,
        engine: Engine,
        embedder: Embedder,
        keys: KeyProvider,
        probe: Probe = no_probe,
        k: int = TOP_K,
    ) -> None:
        self._engine = engine
        self._embedder = embedder
        self._keys = keys
        self._probe = probe
        self._k = k

    def retrieve(self, user: UserContext, query: str) -> RetrievalOutcome:
        try:
            return self._retrieve(user, query)
        except DBAPIError as exc:
            if isinstance(exc.orig, pg_errors.QueryCanceled):
                return PolicyFailure(FailureCause.TIMEOUT)
            return PolicyFailure(FailureCause.STORE_ERROR)
        except SQLAlchemyError:
            return PolicyFailure(FailureCause.STORE_ERROR)
        except (KeyProviderError, DecryptionError):
            return PolicyFailure(FailureCause.PARTIAL_READ)

    def _retrieve(self, user: UserContext, query: str) -> RetrievalOutcome:
        vector = self._embedder.embed(query)
        with Session(self._engine) as session, session.begin():
            user_id = session.execute(active_user_id_query(user)).scalar_one_or_none()
            if user_id is None:
                return Denied(DenialCause.USER_REVOKED)
            rows = search_candidates(session, user, user_id, vector, self._k)
        if not rows:
            return ZeroHits()
        candidates = [
            _Candidate(
                r.id,
                r.document_id,
                r.revision,
                r.classification,
                r.text_ct,
                WrappedKey(r.kek_version, r.dek_wrapped),
            )
            for r in rows
        ]

        self._probe("retrieval_midway")

        # Re-verify the exact chunk set with the same predicate. Anything that
        # changed between the two reads is a grant revoked mid-retrieval.
        with Session(self._engine) as session:
            user_id = session.execute(active_user_id_query(user)).scalar_one_or_none()
            if user_id is None:
                return Denied(DenialCause.USER_REVOKED)
            still = set(
                session.execute(
                    visible_chunks(user, user_id, ChunkRow.id).where(
                        ChunkRow.id.in_([c.chunk_id for c in candidates])
                    )
                )
                .scalars()
                .all()
            )
        if still != {c.chunk_id for c in candidates}:
            return Denied(DenialCause.GRANT_REVOKED_DURING_RETRIEVAL)

        chunks = []
        for c in candidates:
            dek = self._keys.unwrap(c.wrapped)
            text = open_sealed(
                dek,
                c.text_ct,
                chunk_aad(user.tenant, str(c.document_id), c.revision, str(c.chunk_id)),
            )
            chunks.append(
                Chunk(
                    chunk_id=str(c.chunk_id),
                    document_id=str(c.document_id),
                    revision=c.revision,
                    classification=c.classification,
                    text=text.decode(),
                )
            )
        return Retrieved(tuple(chunks))
