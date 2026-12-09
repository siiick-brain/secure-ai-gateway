"""Signed audit checkpoints (C5).

Every 60 seconds or 100 entries per tenant, whichever comes first, the
checkpointer signs (tenant, seq, entry_hash, created_at) of the chain head with
its own key and records it twice: in audit_checkpoint and as one JSON line in a
file on a volume the gateway does not mount. Someone who can rewrite the
database can delete the table rows too; the file is what still proves the
deleted tail existed.

The file is written before the row. A crash between the two leaves a line
without a row, which the next run repeats; the opposite order could leave a
row the file never saw.

    python -m app.audit.checkpointer
"""

from __future__ import annotations

import base64
import json
import os
import signal
import sys
import threading
from dataclasses import asdict, dataclass
from datetime import timedelta
from pathlib import Path
from types import FrameType

from sqlalchemy import Engine, create_engine, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool

from app.audit.canonical import format_timestamp
from app.audit.signing import Signer, SigningError
from app.config import database_url
from app.db.models import AuditChainHead, AuditCheckpoint, AuditEntry

INTERVAL = timedelta(seconds=60)
EVERY_ENTRIES = 100
DEFAULT_FILE = "/var/lib/audit-checkpoints/checkpoints.jsonl"


class CheckpointError(Exception):
    pass


@dataclass(frozen=True, slots=True)
class Checkpoint:
    tenant: str
    seq: int
    entry_hash: str
    created_at: str
    key_id: str = ""
    signature: str = ""

    def signed_bytes(self) -> bytes:
        body = {
            "tenant": self.tenant,
            "seq": self.seq,
            "entry_hash": self.entry_hash,
            "created_at": self.created_at,
        }
        return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()

    def to_line(self) -> str:
        return json.dumps(asdict(self), sort_keys=True, separators=(",", ":")) + "\n"


class Checkpointer:
    def __init__(
        self,
        engine: Engine,
        signer: Signer,
        file_path: str | os.PathLike[str],
        *,
        interval: timedelta = INTERVAL,
        every: int = EVERY_ENTRIES,
    ) -> None:
        self._engine = engine
        self._signer = signer
        self._file = Path(file_path)
        self._interval = interval
        self._every = every
        self._file_lock = threading.Lock()

    def checkpoint(self, tenant: str) -> Checkpoint | None:
        """Sign the tenant's current head. None when the chain is empty."""
        try:
            with Session(self._engine) as session:
                head = session.get(AuditChainHead, tenant)
                if head is None or head.seq == 0:
                    return None
                entry = session.get(AuditEntry, (tenant, head.seq))
                if entry is None or entry.entry_hash != head.entry_hash:
                    # Signing a head that does not match its entry would bless
                    # whatever made them disagree.
                    raise CheckpointError("chain head does not match its entry")
                unsigned = Checkpoint(
                    tenant=tenant,
                    seq=entry.seq,
                    entry_hash=entry.entry_hash,
                    created_at=format_timestamp(entry.created_at),
                )
                entry_created_at = entry.created_at
            signature = self._signer.sign(unsigned.signed_bytes())
            cp = Checkpoint(
                **{
                    **asdict(unsigned),
                    "key_id": self._signer.key_id,
                    "signature": base64.b64encode(signature).decode(),
                }
            )
            self._append_line(cp)
            with Session(self._engine) as session, session.begin():
                session.execute(
                    insert(AuditCheckpoint)
                    .values(
                        tenant=cp.tenant,
                        seq=cp.seq,
                        entry_hash=cp.entry_hash,
                        entry_created_at=entry_created_at,
                        key_id=cp.key_id,
                        signature=cp.signature,
                    )
                    .on_conflict_do_nothing(index_elements=["tenant", "seq"])
                )
        except (SQLAlchemyError, SigningError, OSError) as exc:
            raise CheckpointError(f"checkpoint failed ({type(exc).__name__})") from exc
        return cp

    def due(self, tenant: str) -> bool:
        with Session(self._engine) as session:
            head = session.get(AuditChainHead, tenant)
            if head is None or head.seq == 0:
                return False
            last = session.execute(
                select(AuditCheckpoint.seq, AuditCheckpoint.created_at, func.now())
                .where(AuditCheckpoint.tenant == tenant)
                .order_by(AuditCheckpoint.seq.desc())
                .limit(1)
            ).first()
        if last is None:
            return True
        last_seq, last_at, now = last
        if head.seq <= last_seq:
            return False
        return head.seq - last_seq >= self._every or now - last_at >= self._interval

    def run_once(self) -> list[Checkpoint]:
        with Session(self._engine) as session:
            tenants = list(session.scalars(select(AuditChainHead.tenant)))
        written = []
        for tenant in tenants:
            if self.due(tenant):
                cp = self.checkpoint(tenant)
                if cp is not None:
                    written.append(cp)
        return written

    def run(self, stop: threading.Event, poll_seconds: float = 1.0) -> None:
        while not stop.is_set():
            self.run_once()
            stop.wait(poll_seconds)

    def _append_line(self, cp: Checkpoint) -> None:
        with self._file_lock, self._file.open("a", encoding="utf-8") as fh:
            fh.write(cp.to_line())
            fh.flush()
            os.fsync(fh.fileno())


def read_checkpoint_file(path: str | os.PathLike[str], tenant: str) -> list[Checkpoint]:
    """Lines for one tenant. A line that does not parse is returned as an
    unsigned checkpoint at seq -1 so the verifier reports it instead of
    skipping it."""
    file = Path(path)
    if not file.exists():
        return []
    found = []
    for line in file.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            data = json.loads(line)
            cp = Checkpoint(
                tenant=str(data["tenant"]),
                seq=int(data["seq"]),
                entry_hash=str(data["entry_hash"]),
                created_at=str(data["created_at"]),
                key_id=str(data["key_id"]),
                signature=str(data["signature"]),
            )
        except (ValueError, KeyError, TypeError):
            cp = Checkpoint(tenant=tenant, seq=-1, entry_hash="", created_at="")
        if cp.tenant == tenant:
            found.append(cp)
    return found


def main() -> int:
    from app.audit.hsm_signer import CHECKPOINT_SIGNING, HsmEd25519Signer
    from app.crypto.hsm import HsmConfig, HsmSession

    stop = threading.Event()

    def _stop(_signum: int, _frame: FrameType | None) -> None:
        stop.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    engine = create_engine(database_url(), poolclass=NullPool)
    signer = HsmEd25519Signer(HsmSession(HsmConfig.from_env()), CHECKPOINT_SIGNING)
    checkpointer = Checkpointer(
        engine, signer, os.environ.get("AUDIT_CHECKPOINT_FILE", DEFAULT_FILE)
    )
    try:
        checkpointer.run(stop)
    except CheckpointError as exc:
        # Exit non-zero so the supervisor restarts the process and the gap is
        # visible; carrying on would silently widen the undetectable window.
        print(f"checkpointer stopped: {exc}", file=sys.stderr)
        return 1
    finally:
        signer.close()
        engine.dispose()
    return 0


if __name__ == "__main__":
    sys.exit(main())
