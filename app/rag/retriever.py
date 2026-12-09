"""SQL retriever with the ACL inside the query (C3, C4)."""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from psycopg import errors as pg_errors
from sqlalchemy import Engine, and_, select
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
from app.rag.acl import active_user_id_query, authorized_document_ids
from app.rag.embeddings import Embedder

TOP_K = 5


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

    def _visible_chunks(self, user: UserContext, user_id: uuid.UUID):  # type: ignore[no-untyped-def]
        return (
            select(
                ChunkRow.id,
                ChunkRow.document_id,
                ChunkRow.revision,
                ChunkRow.classification,
                ChunkRow.text_ct,
                Document.kek_version,
                Document.dek_wrapped,
            )
            .join(
                Document,
                and_(
                    Document.id == ChunkRow.document_id,
                    Document.active_revision == ChunkRow.revision,
                ),
            )
            .where(
                ChunkRow.tenant == user.tenant,
                Document.tenant == user.tenant,
                ChunkRow.document_id.in_(authorized_document_ids(user, user_id)),
            )
        )

    def _retrieve(self, user: UserContext, query: str) -> RetrievalOutcome:
        vector = self._embedder.embed(query)
        with Session(self._engine) as session:
            user_id = session.execute(active_user_id_query(user)).scalar_one_or_none()
            if user_id is None:
                return Denied(DenialCause.USER_REVOKED)
            rows = session.execute(
                self._visible_chunks(user, user_id)
                .order_by(ChunkRow.embedding.cosine_distance(vector))
                .limit(self._k)
            ).all()
        if not rows:
            return ZeroHits()
        candidates = [
            _Candidate(r[0], r[1], r[2], r[3], r[4], WrappedKey(r[5], r[6])) for r in rows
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
                    self._visible_chunks(user, user_id).where(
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
