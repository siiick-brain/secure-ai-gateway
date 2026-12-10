"""Signer, sink, checkpointer and verifier together on SoftHSM and PostgreSQL."""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sqlalchemy import Engine, delete, text, update

from app.audit.checkpointer import Checkpointer
from app.audit.hsm_signer import (
    AUDIT_SIGNING,
    CHECKPOINT_SIGNING,
    HsmEd25519Signer,
    load_public_keys,
)
from app.audit.sink import PgAuditSink
from app.audit.verify import verify_tenant
from app.contracts.audit import AuditEvent, Decision, ProhibitedAuditField
from app.crypto.hsm import HsmSession
from app.db.models import AuditEntry
from tests.crypto import hsm_session
from tests.crypto.db import fresh_database

pytestmark = pytest.mark.integration


@pytest.fixture
def engine() -> Iterator[Engine]:
    with fresh_database() as eng:
        yield eng


@pytest.fixture(scope="module")
def signers() -> tuple[HsmEd25519Signer, HsmEd25519Signer]:
    hsm = HsmSession(hsm_session.config())
    return HsmEd25519Signer(hsm, AUDIT_SIGNING), HsmEd25519Signer(hsm, CHECKPOINT_SIGNING)


def _append(engine: Engine, signer: HsmEd25519Signer, n: int, tenant: str = "t1") -> None:
    sink = PgAuditSink(engine, signer)
    for i in range(n):
        sink.append(
            AuditEvent(
                tenant=tenant,
                request_id=str(uuid.uuid4()).upper(),
                user_id=f"synthetic-{i}",
                decision=Decision.RETRIEVAL,
                rule_id="retrieval.synthetic",
                created_at=datetime.now(UTC),
                digests={"query_hmac": f"{i:064x}"},
            )
        )


def _verify(engine: Engine, cp_file: Path | None = None) -> list[str]:
    hsm = HsmSession(hsm_session.config(), login=False)
    entry_keys = load_public_keys(hsm, AUDIT_SIGNING)
    cp_keys = load_public_keys(hsm, CHECKPOINT_SIGNING)
    return verify_tenant(engine, "t1", entry_keys, cp_keys, cp_file)


def _owner_edit(engine: Engine, stmt: object) -> None:
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE audit_log DISABLE TRIGGER audit_log_append_only"))
        conn.execute(stmt)  # type: ignore[call-overload]
        conn.execute(text("ALTER TABLE audit_log ENABLE TRIGGER audit_log_append_only"))


def test_signature_verifies_outside_the_token(
    signers: tuple[HsmEd25519Signer, HsmEd25519Signer],
) -> None:
    signer, _ = signers
    Ed25519PublicKey.from_public_bytes(signer.public_key).verify(signer.sign(b"x"), b"x")
    again = HsmEd25519Signer(HsmSession(hsm_session.config()), AUDIT_SIGNING)
    assert again.key_id == signer.key_id


def test_intact_chain_has_no_findings(
    engine: Engine, signers: tuple[HsmEd25519Signer, HsmEd25519Signer]
) -> None:
    _append(engine, signers[0], 5)
    assert _verify(engine) == []


def test_edit_and_gap_are_reported_by_seq_only(
    engine: Engine, signers: tuple[HsmEd25519Signer, HsmEd25519Signer]
) -> None:
    _append(engine, signers[0], 6)
    _owner_edit(engine, update(AuditEntry).where(AuditEntry.seq == 2).values(user_id="x"))
    _owner_edit(engine, delete(AuditEntry).where(AuditEntry.seq == 4))
    findings = _verify(engine)
    assert "seq 2: entry hash does not match its content" in findings
    assert "seq 2: signature does not verify" in findings
    assert "seq 5: expected seq 4, entries are missing" in findings
    assert not any("synthetic" in f or "query" in f for f in findings)


def test_checkpoint_key_cannot_sign_entries(
    engine: Engine, signers: tuple[HsmEd25519Signer, HsmEd25519Signer]
) -> None:
    _append(engine, signers[1], 1)
    assert _verify(engine) == ["seq 1: signed by an unknown key"]


def test_tail_deletion_is_caught_by_the_external_file(
    engine: Engine, signers: tuple[HsmEd25519Signer, HsmEd25519Signer], tmp_path: Path
) -> None:
    cp_file = tmp_path / "cp.jsonl"
    _append(engine, signers[0], 4)
    cp = Checkpointer(engine, signers[1], cp_file).checkpoint("t1")
    assert cp is not None
    assert cp.seq == 4
    assert _verify(engine, cp_file) == []
    _owner_edit(engine, delete(AuditEntry).where(AuditEntry.seq == 4))
    findings = _verify(engine, cp_file)
    assert "checkpoint at seq 4: the checkpointed entry is missing" in findings


def test_checkpointer_is_due_every_n_entries(
    engine: Engine, signers: tuple[HsmEd25519Signer, HsmEd25519Signer], tmp_path: Path
) -> None:
    cp = Checkpointer(engine, signers[1], tmp_path / "cp.jsonl", every=3)
    assert not cp.due("t1")
    _append(engine, signers[0], 1)
    assert [c.seq for c in cp.run_once()] == [1]
    _append(engine, signers[0], 2)
    assert cp.run_once() == []
    _append(engine, signers[0], 1)
    assert [c.seq for c in cp.run_once()] == [4]


def test_sink_rejects_a_non_uuid_request_id(
    engine: Engine, signers: tuple[HsmEd25519Signer, HsmEd25519Signer]
) -> None:
    with pytest.raises(ProhibitedAuditField):
        PgAuditSink(engine, signers[0]).append(
            AuditEvent(
                tenant="t1",
                request_id="not-a-uuid",
                user_id="u",
                decision=Decision.RETRIEVAL,
                rule_id="r",
                created_at=datetime.now(UTC),
                digests={},
            )
        )
