"""Rotation against SoftHSM and PostgreSQL: crashes at each step, resume,
racing rotators and purge."""

from __future__ import annotations

import secrets
import threading
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from app.contracts.keys import WrappedKey
from app.crypto.envelope import document_aad, new_data_key, open_sealed, seal
from app.crypto.hsm import HsmSession
from app.crypto.hsm_provider import DbActiveVersion, HsmKeyProvider
from app.crypto.rotation import MIDWAY, KeyRotator, versions_in_use
from app.db.models import Document, KeyVersion
from tests.crypto import hsm_session
from tests.crypto.db import fresh_database

pytestmark = pytest.mark.integration

DOCS = 25


class Crash(Exception):
    pass


@pytest.fixture
def engine() -> Iterator[Engine]:
    with fresh_database() as eng:
        yield eng


def _provider(engine: Engine, prefix: str) -> HsmKeyProvider:
    return HsmKeyProvider(HsmSession(hsm_session.config(prefix)), DbActiveVersion(engine))


def _seed(engine: Engine) -> tuple[str, HsmKeyProvider]:
    prefix = f"rot-{secrets.token_hex(4)}/"
    keys = _provider(engine, prefix)
    KeyRotator(engine, keys).initialize()
    with Session(engine) as s, s.begin():
        for i in range(DOCS):
            doc_id = uuid.uuid4()
            dek = new_data_key()
            wrapped = keys.wrap(dek)
            aad = document_aad("t1", str(doc_id), "body")
            s.add(
                Document(
                    id=doc_id,
                    tenant="t1",
                    classification="restricted",
                    title_ct=seal(dek, b"", document_aad("t1", str(doc_id), "title")),
                    body_ct=seal(dek, f"synthetic body {i}".encode(), aad),
                    dek_wrapped=wrapped.blob,
                    kek_version=wrapped.kek_version,
                )
            )
    return prefix, keys


def _all_readable(engine: Engine, keys: HsmKeyProvider) -> None:
    with Session(engine) as s:
        docs = s.scalars(select(Document)).all()
    assert len(docs) == DOCS
    for d in docs:
        dek = keys.unwrap(WrappedKey(d.kek_version, d.dek_wrapped))
        assert open_sealed(dek, d.body_ct, document_aad("t1", str(d.id), "body"))


def _statuses(engine: Engine) -> dict[int, str]:
    with Session(engine) as s:
        return {r.version: r.status for r in s.scalars(select(KeyVersion))}


def _crash_at_midway(point: str) -> None:
    if point == MIDWAY:
        raise Crash


def test_interrupted_rotation_resumes_with_fresh_sessions(engine: Engine) -> None:
    prefix, keys = _seed(engine)
    with pytest.raises(Crash):
        KeyRotator(engine, keys, probe=_crash_at_midway, batch_size=10).rotate()
    assert versions_in_use(engine) == {1, 2}
    assert _statuses(engine) == {1: "retiring", 2: "active"}
    keys.close()

    restarted = _provider(engine, prefix)
    _all_readable(engine, restarted)
    assert KeyRotator(engine, restarted, batch_size=10).rotate() == 2
    assert versions_in_use(engine) == {2}
    assert _statuses(engine) == {1: "retired", 2: "active"}
    _all_readable(engine, restarted)


def test_crash_between_token_and_registry_reuses_the_key(engine: Engine) -> None:
    _prefix, keys = _seed(engine)
    keys.ensure_version(2)  # step 1 created the token object, then the process died
    rotator = KeyRotator(engine, keys)
    assert rotator.reconcile() == [2]
    assert rotator.rotate() == 2
    assert keys.token_versions() == [1, 2]
    _all_readable(engine, keys)


def test_racing_rotators_converge_on_one_version(engine: Engine) -> None:
    prefix, _keys = _seed(engine)
    errors: list[BaseException] = []

    def run() -> None:
        try:
            KeyRotator(engine, _provider(engine, prefix), batch_size=5).rotate()
        except BaseException as exc:  # noqa: BLE001 (surfaced by the assert below)
            errors.append(exc)

    threads = [threading.Thread(target=run) for _ in range(3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert errors == []
    assert versions_in_use(engine) == {2}
    assert _statuses(engine)[2] == "active"
    _all_readable(engine, _provider(engine, prefix))


def test_purge_destroys_only_old_unreferenced_versions(engine: Engine) -> None:
    _prefix, keys = _seed(engine)
    rotator = KeyRotator(engine, keys)
    rotator.rotate()
    assert rotator.purge_retired(timedelta(days=30)) == []
    later = datetime.now(UTC) + timedelta(days=31)
    assert rotator.purge_retired(timedelta(days=30), now=later) == [1]
    assert keys.token_versions() == [2]
    _all_readable(engine, keys)
