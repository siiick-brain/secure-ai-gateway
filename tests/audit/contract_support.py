"""Audit hooks the contract harness calls (C5)."""

from __future__ import annotations

import hashlib
import secrets
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

from sqlalchemy import delete, func, select, text, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.audit.checkpointer import Checkpointer
from app.audit.hsm_signer import AUDIT_SIGNING, CHECKPOINT_SIGNING, HsmEd25519Signer
from app.audit.sink import PgAuditSink
from app.contracts.audit import GENESIS_HASH, SCHEMA_VERSION, AuditEvent, Decision
from app.crypto.hsm import HsmSession
from app.db.models import AuditChainHead, AuditCheckpoint, AuditEntry
from tests.crypto import hsm_session

if TYPE_CHECKING:
    from tests.contract.harness import TamperAction
    from tests.contract.stack_impl import StackImpl

_lock = threading.Lock()
_checkpoint_dir: Path | None = None
_checkpoint_signer: HsmEd25519Signer | None = None


def make_signer() -> HsmEd25519Signer:
    return HsmEd25519Signer(HsmSession(hsm_session.config()), AUDIT_SIGNING)


def checkpoint_file(stack: StackImpl) -> Path:
    """Stand-in for the checkpointer's own volume: one file per stack in a
    directory the gateway code never writes to."""
    global _checkpoint_dir
    with _lock:
        if _checkpoint_dir is None:
            _checkpoint_dir = Path(tempfile.mkdtemp(prefix="audit-checkpoints-"))
    return _checkpoint_dir / f"{stack.database}.jsonl"


def _checkpointer(stack: StackImpl) -> Checkpointer:
    global _checkpoint_signer
    with _lock:
        if _checkpoint_signer is None:
            _checkpoint_signer = HsmEd25519Signer(
                HsmSession(hsm_session.config()), CHECKPOINT_SIGNING
            )
    return Checkpointer(stack.engine("checkpointer"), _checkpoint_signer, checkpoint_file(stack))


def _event(stack: StackImpl, tenant: str, n: str) -> AuditEvent:
    return AuditEvent(
        tenant=tenant,
        request_id=str(uuid.uuid4()),
        user_id=f"synthetic-user-{n}",
        decision=Decision.RETRIEVAL,
        rule_id="retrieval.synthetic",
        created_at=datetime.now(UTC),
        digests={"query_hmac": stack.keys.audit_digest(tenant, f"synthetic query {n}".encode())},
    )


def append_concurrently(
    stack: StackImpl, tenant: str, appenders: int, entries_each: int, roll_back_one: bool
) -> None:
    sink = PgAuditSink(stack.engine("audit_sink"), stack.signer)
    holding = threading.Event()

    def append(i: int) -> None:
        if roll_back_one and not holding.wait(10):
            raise TimeoutError("rolling-back transaction never took the head")
        for j in range(entries_each):
            sink.append(_event(stack, tenant, f"{i}-{j}"))

    def take_head_then_roll_back() -> None:
        engine = stack.engine("audit_sink")
        with Session(engine) as session:
            session.execute(
                insert(AuditChainHead)
                .values(tenant=tenant, seq=0, entry_hash=GENESIS_HASH)
                .on_conflict_do_nothing()
            )
            session.commit()
            head = session.execute(
                select(AuditChainHead).where(AuditChainHead.tenant == tenant).with_for_update()
            ).scalar_one()
            seq = head.seq + 1
            session.add(
                AuditEntry(
                    tenant=tenant,
                    seq=seq,
                    schema_version=SCHEMA_VERSION,
                    prev_hash=head.entry_hash,
                    created_at=datetime.now(UTC),
                    request_id=uuid.uuid4(),
                    user_id="synthetic-user-rollback",
                    decision=str(Decision.RETRIEVAL),
                    rule_id="retrieval.synthetic",
                    digests={},
                    key_id="rollback",
                    entry_hash=hashlib.sha256(secrets.token_bytes(16)).hexdigest(),
                    signature="rollback",
                )
            )
            head.seq = seq
            session.flush()
            holding.set()
            time.sleep(0.5)  # the other appenders queue on the head row lock
            session.rollback()

    with ThreadPoolExecutor(appenders + 1) as pool:
        futures = [pool.submit(append, i) for i in range(appenders)]
        if roll_back_one:
            futures.append(pool.submit(take_head_then_roll_back))
        for future in futures:
            future.result(timeout=120)


def checkpoint(stack: StackImpl, tenant: str) -> None:
    _checkpointer(stack).checkpoint(tenant)


def tamper(stack: StackImpl, tenant: str, action: TamperAction) -> None:
    """Owner-rights tampering. The append-only trigger stops the application
    role and mistakes, not the table owner, so it is switched off here."""
    in_tenant = AuditEntry.tenant == tenant
    with stack.owner.begin() as conn:
        conn.execute(text("ALTER TABLE audit_log DISABLE TRIGGER audit_log_append_only"))
        if action == "edit":
            conn.execute(
                update(AuditEntry)
                .where(in_tenant, AuditEntry.seq == 3)
                .values(rule_id="retrieval.allowed")
            )
        elif action == "delete":
            conn.execute(delete(AuditEntry).where(in_tenant, AuditEntry.seq == 5))
        elif action == "reorder":
            for old, new in ((4, -4), (5, 4), (-4, 5)):
                conn.execute(
                    update(AuditEntry).where(in_tenant, AuditEntry.seq == old).values(seq=new)
                )
        elif action == "delete_checkpointed_tail":
            # The strongest database-only attacker: drop the tail through the
            # checkpointed entry, rewind the head and delete the checkpoint rows
            # so the database looks consistent. Only the external file remains.
            last = conn.execute(
                select(func.max(AuditCheckpoint.seq)).where(AuditCheckpoint.tenant == tenant)
            ).scalar_one()
            keep = last - 2
            conn.execute(delete(AuditEntry).where(in_tenant, AuditEntry.seq > keep))
            kept_hash = conn.execute(
                select(AuditEntry.entry_hash).where(in_tenant, AuditEntry.seq == keep)
            ).scalar_one()
            conn.execute(
                update(AuditChainHead)
                .where(AuditChainHead.tenant == tenant)
                .values(seq=keep, entry_hash=kept_hash)
            )
            conn.execute(delete(AuditCheckpoint).where(AuditCheckpoint.tenant == tenant))
        else:
            raise ValueError(f"unknown tamper action {action!r}")
        conn.execute(text("ALTER TABLE audit_log ENABLE TRIGGER audit_log_append_only"))


def verify(stack: StackImpl, tenant: str) -> list[str]:
    """Run the verification CLI as a separate process, as an investigator would."""
    env = hsm_session.env()
    env["PGDATABASE"] = stack.database
    result = subprocess.run(  # noqa: S603
        [
            sys.executable,
            "-m",
            "app.audit.verify",
            "--tenant",
            tenant,
            "--checkpoint-file",
            str(checkpoint_file(stack)),
        ],
        cwd=hsm_session.ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    if result.returncode not in (0, 1):
        raise AssertionError(f"verifier could not run: {result.stderr.strip()}")
    return [line for line in result.stdout.splitlines() if line.strip()]
