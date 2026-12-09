"""KEK rotation and crash recovery (D1).

Rotation re-wraps data keys only; document and chunk ciphertext never changes.
Every step is safe to repeat, so the answer to any interruption is to run
rotate() again:

1. Create the next KEK in the token, then its registry row as pending.
2. One transaction: active -> retiring, pending -> active.
3. Batches of documents not on the active version: unwrap, wrap with the active
   version, UPDATE ... WHERE kek_version = <old> (compare-and-set). Commit per
   batch. Rows are claimed with SKIP LOCKED so parallel workers split the work.
4. A retiring version that no document references becomes retired. Its token
   object stays until purge_retired() runs after a retention period.

A document stays readable throughout: its row names the KEK that wrapped it,
and no KEK is destroyed while a row references it.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Protocol

from sqlalchemy import Engine, func, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.contracts.keys import KeyProvider, WrappedKey
from app.crypto.hsm_provider import kek_label
from app.db.models import Document, KeyVersion
from app.probes import Probe, no_probe

BATCH_SIZE = 100
MIDWAY = "key_rotation_midway"
# Arbitrary constant naming the registry lock (ASCII "keyrota").
_REGISTRY_LOCK = 0x6B6579726F7461


def _lock_registry(session: Session) -> None:
    """Serialize registry changes. Row locks alone are not enough: a waiter on
    SELECT ... FOR UPDATE wakes with its old snapshot, sees the re-checked old
    rows but not the version row the winner inserted, and finds no active
    version. After this lock the next statement takes a fresh snapshot."""
    session.execute(select(func.pg_advisory_xact_lock(_REGISTRY_LOCK)))


class RotationError(Exception):
    pass


class RotatableKeys(KeyProvider, Protocol):
    def wrap_with(self, version: int, dek: bytes) -> WrappedKey: ...

    def activate(self, version: int) -> None: ...

    def ensure_version(self, version: int) -> None: ...

    def token_versions(self) -> list[int]: ...


class KeyRotator:
    def __init__(
        self,
        engine: Engine,
        keys: RotatableKeys,
        *,
        probe: Probe = no_probe,
        batch_size: int = BATCH_SIZE,
    ) -> None:
        self._engine = engine
        self._keys = keys
        self._probe = probe
        self._batch = batch_size

    def initialize(self) -> int:
        """First start: make sure kek-v1 exists and is registered as active."""
        with Session(self._engine) as session, session.begin():
            _lock_registry(session)
            rows = session.scalars(select(KeyVersion).with_for_update()).all()
            active = [r.version for r in rows if r.status == "active"]
            if active:
                return active[0]
            if rows:
                raise RotationError("key registry has versions but none is active")
            self._keys.ensure_version(1)
            session.add(KeyVersion(version=1, label=kek_label(1), status="active"))
        self._keys.activate(1)
        return 1

    def reconcile(self) -> list[int]:
        """Register token KEKs the registry does not know as pending: step 1
        crashed between creating the token object and inserting its row."""
        in_token = set(self._keys.token_versions())
        with Session(self._engine) as session, session.begin():
            known = set(session.scalars(select(KeyVersion.version)))
            added = sorted(in_token - known)
            for version in added:
                session.execute(
                    insert(KeyVersion)
                    .values(version=version, label=kek_label(version), status="pending")
                    .on_conflict_do_nothing()
                )
        return added

    def rotate(self) -> int:
        """Start a rotation, or finish the one in progress. Returns the version
        every data key is wrapped with afterwards."""
        self.reconcile()
        active = self._advance()
        self._keys.activate(active)
        self._rewrap(active)
        self._retire_unreferenced(active)
        return active

    def purge_retired(self, retention: timedelta, now: datetime | None = None) -> list[int]:
        """Destroy token objects of versions retired longer than retention ago
        that no document references."""
        cutoff = (now or datetime.now(UTC)) - retention
        purged = []
        with Session(self._engine) as session, session.begin():
            due = session.scalars(
                select(KeyVersion.version)
                .where(KeyVersion.status == "retired", KeyVersion.retired_at <= cutoff)
                .with_for_update()
            ).all()
            in_use = self._versions_in_use(session)
            in_token = set(self._keys.token_versions())
            for version in due:
                if version not in in_use and version in in_token:
                    self._keys.retire_version(version)
                    purged.append(version)
        return purged

    # -- steps -----------------------------------------------------------------

    def _advance(self) -> int:
        """Steps 1 and 2 under the registry lock, so two rotation requests
        cannot both create a version."""
        with Session(self._engine) as session, session.begin():
            _lock_registry(session)
            rows = {
                r.version: r
                for r in session.scalars(
                    select(KeyVersion).order_by(KeyVersion.version).with_for_update()
                )
            }
            active = [v for v, r in rows.items() if r.status == "active"]
            if len(active) != 1:
                raise RotationError("key registry must have exactly one active version")
            current = active[0]
            if any(r.status == "retiring" for r in rows.values()):
                return current
            pending = sorted(v for v, r in rows.items() if r.status == "pending" and v > current)
            if pending:
                target = pending[0]
                self._keys.ensure_version(target)
            else:
                target = max(rows) + 1
                # Token first: a crash after this line leaves an object that
                # reconcile() registers, never a row without a key.
                self._keys.ensure_version(target)
                session.add(KeyVersion(version=target, label=kek_label(target), status="pending"))
                session.flush()
            # Order matters for the one-active unique index.
            session.execute(
                update(KeyVersion).where(KeyVersion.version == current).values(status="retiring")
            )
            session.execute(
                update(KeyVersion).where(KeyVersion.version == target).values(status="active")
            )
            return target

    def _rewrap(self, target: int) -> None:
        while True:
            with Session(self._engine) as session, session.begin():
                rows = session.execute(
                    select(Document.id, Document.kek_version, Document.dek_wrapped)
                    .where(Document.kek_version != target)
                    .order_by(Document.id)
                    .limit(self._batch)
                    .with_for_update(skip_locked=True)
                ).all()
                if not rows:
                    return
                for doc_id, version, blob in rows:
                    dek = self._keys.unwrap(WrappedKey(version, blob))
                    wrapped = self._keys.wrap_with(target, dek)
                    del dek
                    session.execute(
                        update(Document)
                        .where(Document.id == doc_id, Document.kek_version == version)
                        .values(dek_wrapped=wrapped.blob, kek_version=target)
                    )
            self._probe(MIDWAY)

    def _retire_unreferenced(self, active: int) -> None:
        with Session(self._engine) as session, session.begin():
            in_use = self._versions_in_use(session)
            # A document written by a process that read the old active version
            # just before step 2 can land after this check. Its KEK stays in
            # the token (retired, not purged) and the next rotate() re-wraps it.
            stmt = update(KeyVersion).where(
                KeyVersion.status == "retiring", KeyVersion.version != active
            )
            if in_use:
                stmt = stmt.where(KeyVersion.version.not_in(in_use))
            session.execute(stmt.values(status="retired", retired_at=datetime.now(UTC)))

    @staticmethod
    def _versions_in_use(session: Session) -> set[int]:
        return set(session.scalars(select(Document.kek_version).distinct()))


def versions_in_use(engine: Engine) -> set[int]:
    with Session(engine) as session:
        return KeyRotator._versions_in_use(session)
