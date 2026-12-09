"""Document ingestion with atomic revision publish (C3, D1)."""

from __future__ import annotations

import uuid

from sqlalchemy import Engine, delete, func, select
from sqlalchemy.orm import Session

from app.contracts.keys import KeyProvider, WrappedKey
from app.crypto.envelope import chunk_aad, document_aad, new_data_key, seal
from app.db.models import Chunk, Document
from app.probes import Probe, no_probe
from app.rag.chunking import chunk_text
from app.rag.embeddings import Embedder


class Ingestor:
    def __init__(
        self, engine: Engine, keys: KeyProvider, embedder: Embedder, probe: Probe = no_probe
    ) -> None:
        self._engine = engine
        self._keys = keys
        self._embedder = embedder
        self._probe = probe

    def create_document(
        self, tenant: str, title: str, body: str, classification: str = "restricted"
    ) -> uuid.UUID:
        dek = new_data_key()
        wrapped = self._keys.wrap(dek)
        doc_id = uuid.uuid4()
        with Session(self._engine) as session, session.begin():
            session.add(
                Document(
                    id=doc_id,
                    tenant=tenant,
                    classification=classification,
                    title_ct=seal(dek, title.encode(), document_aad(tenant, str(doc_id), "title")),
                    body_ct=seal(dek, b"", document_aad(tenant, str(doc_id), "body")),
                    dek_wrapped=wrapped.blob,
                    kek_version=wrapped.kek_version,
                    active_revision=None,
                )
            )
        self.publish_revision(doc_id, body)
        return doc_id

    def publish_revision(self, document_id: uuid.UUID, body: str) -> int:
        """Write every chunk of the new revision while it is invisible, then flip
        active_revision in one transaction. Readers see the old revision or the new
        one, never a mix. On failure the partial revision is deleted."""
        with Session(self._engine) as session:
            doc = session.get(Document, document_id)
            if doc is None:
                raise LookupError("no such document")
            tenant, classification = doc.tenant, doc.classification
            wrapped = WrappedKey(doc.kek_version, doc.dek_wrapped)
            latest = session.execute(
                select(func.max(Chunk.revision)).where(Chunk.document_id == document_id)
            ).scalar_one()
            revision = max(latest or 0, doc.active_revision or 0) + 1
        dek = self._keys.unwrap(wrapped)
        texts = chunk_text(body)
        half = len(texts) // 2

        def write(part: list[tuple[int, str]]) -> None:
            with Session(self._engine) as session, session.begin():
                for ordinal, text in part:
                    chunk_id = uuid.uuid4()
                    session.add(
                        Chunk(
                            id=chunk_id,
                            document_id=document_id,
                            tenant=tenant,
                            revision=revision,
                            ordinal=ordinal,
                            classification=classification,
                            text_ct=seal(
                                dek,
                                text.encode(),
                                chunk_aad(tenant, str(document_id), revision, str(chunk_id)),
                            ),
                            embedding=self._embedder.embed(text),
                        )
                    )

        numbered = list(enumerate(texts))
        try:
            write(numbered[:half])
            self._probe("reingest_midway")
            write(numbered[half:])
            with Session(self._engine) as session, session.begin():
                doc = session.get(Document, document_id, with_for_update=True)
                assert doc is not None  # noqa: S101  # row lock just taken
                doc.active_revision = revision
                doc.body_ct = seal(
                    dek, body.encode(), document_aad(tenant, str(document_id), "body")
                )
                session.execute(
                    delete(Chunk).where(
                        Chunk.document_id == document_id, Chunk.revision != revision
                    )
                )
        except BaseException:
            with Session(self._engine) as session, session.begin():
                session.execute(
                    delete(Chunk).where(
                        Chunk.document_id == document_id, Chunk.revision == revision
                    )
                )
            raise
        return revision
