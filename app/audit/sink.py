"""PostgreSQL audit sink with a per-tenant hash chain (C5)."""

from __future__ import annotations

import base64
import hashlib
import uuid

from sqlalchemy import Engine, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.audit.canonical import canonical_bytes, check_digests, format_timestamp
from app.audit.signing import Signer, SigningError
from app.contracts.audit import (
    GENESIS_HASH,
    SCHEMA_VERSION,
    AuditEvent,
    AuditReceipt,
    AuditSinkError,
    Decision,
    ProhibitedAuditField,
)
from app.db.models import AuditChainHead, AuditEntry


class PgAuditSink:
    def __init__(self, engine: Engine, signer: Signer) -> None:
        self._engine = engine
        self._signer = signer

    def append(self, event: AuditEvent) -> AuditReceipt:
        # Validation errors (ProhibitedAuditField) propagate as they are: they are
        # caller bugs, and the caller still withholds the answer.
        digests = check_digests(event.digests)
        created_at = format_timestamp(event.created_at)
        Decision(event.decision)
        # Sign the canonical form of the id, the same text the verifier rebuilds
        # from the uuid column. Signing the caller's spelling would make an
        # uppercase id fail verification later.
        try:
            request_id = uuid.UUID(event.request_id)
        except (ValueError, TypeError) as exc:
            raise ProhibitedAuditField("request_id must be a UUID") from exc
        try:
            with Session(self._engine) as session, session.begin():
                session.execute(
                    insert(AuditChainHead)
                    .values(tenant=event.tenant, seq=0, entry_hash=GENESIS_HASH)
                    .on_conflict_do_nothing()
                )
                # The row lock serializes appends per tenant. A rollback releases
                # it with the head unchanged, so the next appender reuses the seq.
                head = session.execute(
                    select(AuditChainHead)
                    .where(AuditChainHead.tenant == event.tenant)
                    .with_for_update()
                ).scalar_one()
                fields: dict[str, object] = {
                    "schema_version": SCHEMA_VERSION,
                    "tenant": event.tenant,
                    "seq": head.seq + 1,
                    "prev_hash": head.entry_hash,
                    "created_at": created_at,
                    "request_id": str(request_id),
                    "user_id": event.user_id,
                    "decision": str(event.decision),
                    "rule_id": event.rule_id,
                    "digests": digests,
                    "key_id": self._signer.key_id,
                }
                body = canonical_bytes(fields)
                entry_hash = hashlib.sha256(body).hexdigest()
                signature = base64.b64encode(self._signer.sign(body)).decode()
                session.add(
                    AuditEntry(
                        tenant=event.tenant,
                        seq=head.seq + 1,
                        schema_version=SCHEMA_VERSION,
                        prev_hash=head.entry_hash,
                        created_at=event.created_at,
                        request_id=request_id,
                        user_id=event.user_id,
                        decision=str(event.decision),
                        rule_id=event.rule_id,
                        digests=digests,
                        key_id=self._signer.key_id,
                        entry_hash=entry_hash,
                        signature=signature,
                    )
                )
                head.seq += 1
                head.entry_hash = entry_hash
                seq = head.seq
        except (SQLAlchemyError, SigningError) as exc:
            raise AuditSinkError from exc
        return AuditReceipt(tenant=event.tenant, seq=seq, entry_hash=entry_hash)
