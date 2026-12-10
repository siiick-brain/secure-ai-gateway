"""Retriever and ACL predicate against a real PostgreSQL with pgvector."""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

import psycopg
import pytest
from sqlalchemy import Engine, create_engine, delete, event, func, select, text
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool

from app.contracts.identity import UserContext
from app.contracts.keys import KeyProviderError, WrappedKey
from app.contracts.retrieval import (
    DenialCause,
    Denied,
    FailureCause,
    PolicyFailure,
    Retrieved,
    ZeroHits,
)
from app.db.models import Chunk, Document, Grant, Group, GroupMember, KeyVersion, User
from app.rag import retriever as retriever_module
from app.rag.acl import visible_chunks
from app.rag.embeddings import HashEmbedder
from app.rag.grants import grant, revoke_grant
from app.rag.ingest import Ingestor
from app.rag.retriever import PgRetriever, ann_search, count_eligible
from tests.crypto.ephemeral import EphemeralKeyProvider
from tests.rag.database_clone import cloned_database

pytestmark = pytest.mark.integration

QUESTION = "troponin results after chest pain admission"


@dataclass
class World:
    engine: Engine
    keys: EphemeralKeyProvider
    users: dict[str, uuid.UUID] = field(default_factory=dict)
    groups: dict[str, uuid.UUID] = field(default_factory=dict)

    def user(self, name: str, tenant: str = "t1") -> uuid.UUID:
        if name not in self.users:
            uid = uuid.uuid4()
            with Session(self.engine) as s, s.begin():
                s.add(User(id=uid, tenant=tenant, user_name=name, external_id=f"sub-{name}"))
            self.users[name] = uid
        return self.users[name]

    def group(self, name: str, members: tuple[str, ...] = ()) -> uuid.UUID:
        gid = uuid.uuid4()
        with Session(self.engine) as s, s.begin():
            s.add(Group(id=gid, tenant="t1", display_name=name))
            s.flush()
            for m in members:
                s.add(GroupMember(group_id=gid, user_id=self.user(m)))
        self.groups[name] = gid
        return gid

    def doc(self, body: str, tenant: str = "t1", readers: tuple[str, ...] = ()) -> uuid.UUID:
        doc_id = Ingestor(self.engine, self.keys, HashEmbedder()).create_document(
            tenant, "synthetic", body
        )
        for r in readers:
            grant(self.engine, tenant, doc_id, "user", self.user(r))
        return doc_id

    def retriever(self, **kwargs: Any) -> PgRetriever:
        return PgRetriever(self.engine, HashEmbedder(), self.keys, **kwargs)


def ctx(name: str, groups: tuple[str, ...] = (), tenant: str = "t1") -> UserContext:
    return UserContext(
        user_id=f"sub-{name}", tenant=tenant, groups=frozenset(groups), roles=frozenset()
    )


@pytest.fixture(scope="module")
def _database() -> Iterator[Engine]:
    with cloned_database("ragtest") as engine:
        yield engine


@pytest.fixture
def world(_database: Engine) -> Iterator[World]:
    keys = EphemeralKeyProvider()
    with Session(_database) as s, s.begin():
        # Each test starts from empty tables; the cascade clears chunks and grants.
        for model in (Grant, Chunk, Document, GroupMember, Group, User, KeyVersion):
            s.execute(delete(model))
        s.add(KeyVersion(version=keys.active_version(), label="kek-test", status="active"))
    yield World(_database, keys)


def _visible_docs(w: World, user: UserContext) -> set[uuid.UUID]:
    user_id = w.users[user.user_id.removeprefix("sub-")]
    with Session(w.engine) as s:
        by_set = set(s.execute(visible_chunks(user, user_id, Chunk.document_id)).scalars())
        per_row = set(
            s.execute(
                visible_chunks(user, user_id, Chunk.document_id, per_row_grant_check=True)
            ).scalars()
        )
    # Both grant checks must agree on every case these tests build.
    assert by_set == per_row
    return by_set


# -- ACL predicate -------------------------------------------------------------


def test_user_grant_is_visible_until_revoked(world: World) -> None:
    doc = world.doc("Cardiology note.", readers=("alice",))
    assert _visible_docs(world, ctx("alice")) == {doc}
    revoke_grant(world.engine, "t1", doc, "user", world.users["alice"])
    assert _visible_docs(world, ctx("alice")) == set()


def test_group_grant_needs_token_group_and_membership(world: World) -> None:
    world.user("alice")
    world.user("bob")
    gid = world.group("cardiology", members=("alice",))
    doc = world.doc("Cardiology note.")
    grant(world.engine, "t1", doc, "group", gid)
    assert _visible_docs(world, ctx("alice", groups=("cardiology",))) == {doc}
    # Member, but the token no longer lists the group.
    assert _visible_docs(world, ctx("alice")) == set()
    # The token lists the group, but SCIM removed the membership.
    assert _visible_docs(world, ctx("bob", groups=("cardiology",))) == set()


def test_grant_row_naming_another_tenants_document_reveals_nothing(world: World) -> None:
    other = world.doc("Tenant two note.", tenant="t2")
    grant(world.engine, "t1", other, "user", world.user("alice"))
    assert _visible_docs(world, ctx("alice")) == set()


def test_unpublished_revision_is_invisible_mid_ingestion(world: World) -> None:
    doc = world.doc("Old revision text.", readers=("alice",))
    seen: list[int] = []

    def probe(point: str) -> None:
        if point == "reingest_midway":
            with Session(world.engine) as s:
                seen.extend(
                    s.execute(
                        visible_chunks(ctx("alice"), world.users["alice"], Chunk.revision)
                    ).scalars()
                )

    Ingestor(world.engine, world.keys, HashEmbedder(), probe=probe).publish_revision(
        doc, "New one.\n\nNew two."
    )
    assert seen == [1]
    with Session(world.engine) as s:
        after = s.execute(
            visible_chunks(ctx("alice"), world.users["alice"], Chunk.revision)
        ).scalars()
        assert sorted(after) == [2, 2]


# -- plan selection ------------------------------------------------------------


def test_count_eligible_stops_after_the_cap(world: World) -> None:
    world.doc("\n\n".join(f"Paragraph {i}." for i in range(6)), readers=("alice",))
    with Session(world.engine) as s:
        assert count_eligible(s, ctx("alice"), world.users["alice"], cap=100) == 6
        assert count_eligible(s, ctx("alice"), world.users["alice"], cap=2) == 3


@pytest.mark.parametrize("threshold, plan", [(5_000, "exact"), (0, "ann")])
def test_plan_follows_the_eligible_count(
    world: World, monkeypatch: pytest.MonkeyPatch, threshold: int, plan: str
) -> None:
    world.doc("Troponin results after chest pain admission.", readers=("alice",))
    world.doc("Routine dermatology visit.", readers=("alice",))
    used: list[str] = []
    for name in ("exact", "ann"):
        real = getattr(retriever_module, f"{name}_search")

        def spy(*args: Any, _real: Any = real, _name: str = name) -> Any:
            used.append(_name)
            return _real(*args)

        monkeypatch.setattr(retriever_module, f"{name}_search", spy)
    monkeypatch.setattr(retriever_module, "EXACT_SEARCH_MAX_ELIGIBLE", threshold)
    out = world.retriever().retrieve(ctx("alice"), QUESTION)
    assert used == [plan]
    assert isinstance(out, Retrieved)
    assert "Troponin" in out.chunks[0].text


def test_user_with_no_eligible_rows_skips_the_vector_search(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    world.doc("Troponin results after chest pain admission.", readers=("alice",))
    world.user("bob")

    def fail(*_args: Any) -> Any:
        raise AssertionError("no search should run")

    monkeypatch.setattr(retriever_module, "exact_search", fail)
    monkeypatch.setattr(retriever_module, "ann_search", fail)
    assert world.retriever().retrieve(ctx("bob"), QUESTION) == ZeroHits()


@pytest.mark.parametrize("threshold", [5_000, 0], ids=["exact", "ann"])
def test_forbidden_nearest_match_is_never_returned(
    world: World, monkeypatch: pytest.MonkeyPatch, threshold: int
) -> None:
    monkeypatch.setattr(retriever_module, "EXACT_SEARCH_MAX_ELIGIBLE", threshold)
    forbidden = world.doc(QUESTION + " FORBIDDEN-MARKER", readers=("carol",))
    for i in range(3):
        world.doc(f"Dermatology visit {i}.", readers=("bob",))
    out = world.retriever().retrieve(ctx("bob"), QUESTION)
    assert isinstance(out, Retrieved)
    assert len(out.chunks) == 3
    assert all(c.document_id != str(forbidden) for c in out.chunks)
    assert all("FORBIDDEN" not in c.text for c in out.chunks)


def test_ann_settings_end_with_the_transaction(world: World) -> None:
    world.doc("Troponin note.", readers=("alice",))
    engine = create_engine(world.engine.url, pool_size=1, max_overflow=0)
    try:
        with Session(engine) as s, s.begin():
            ann_search(s, ctx("alice"), world.users["alice"], HashEmbedder().embed(QUESTION), 5)
            assert s.execute(select(func.current_setting("hnsw.iterative_scan"))).scalar() == (
                "relaxed_order"
            )
        with Session(engine) as s:
            # Same pooled connection, next transaction: back to the defaults.
            assert s.execute(select(func.current_setting("hnsw.iterative_scan"))).scalar() == (
                "off"
            )
            assert s.execute(select(func.current_setting("hnsw.ef_search"))).scalar() == "40"
    finally:
        engine.dispose()


# -- typed outcomes ------------------------------------------------------------


def test_outcomes_retrieved_zero_hits_and_unknown_user(world: World) -> None:
    world.doc("Troponin results after chest pain admission.", readers=("alice",))
    world.user("bob")
    r = world.retriever()
    assert isinstance(r.retrieve(ctx("alice"), QUESTION), Retrieved)
    assert r.retrieve(ctx("bob"), QUESTION) == ZeroHits()
    assert r.retrieve(ctx("nobody"), QUESTION) == Denied(DenialCause.USER_REVOKED)
    # The same subject in another tenant is a different, unprovisioned user.
    assert r.retrieve(ctx("alice", tenant="t2"), QUESTION) == Denied(DenialCause.USER_REVOKED)


def test_grant_revoked_between_reads_is_denied(world: World) -> None:
    doc = world.doc("Troponin results after chest pain admission.", readers=("alice",))

    def probe(point: str) -> None:
        if point == "retrieval_midway":
            revoke_grant(world.engine, "t1", doc, "user", world.users["alice"])

    out = world.retriever(probe=probe).retrieve(ctx("alice"), QUESTION)
    assert out == Denied(DenialCause.GRANT_REVOKED_DURING_RETRIEVAL)


def test_unreachable_store_is_policy_failure(world: World) -> None:
    world.doc("Troponin note.", readers=("alice",))
    broken = create_engine(world.engine.url, poolclass=NullPool)

    @event.listens_for(broken, "do_connect")
    def _down(*_args: Any) -> None:
        raise psycopg.OperationalError("policy store unavailable")

    try:
        out = PgRetriever(broken, HashEmbedder(), world.keys).retrieve(ctx("alice"), QUESTION)
    finally:
        broken.dispose()
    assert out == PolicyFailure(FailureCause.STORE_ERROR)


def test_statement_timeout_is_policy_failure(world: World) -> None:
    world.doc("Troponin note.", readers=("alice",))
    slow = create_engine(
        world.engine.url, poolclass=NullPool, connect_args={"options": "-c statement_timeout=300"}
    )
    try:
        with world.engine.connect() as locker, locker.begin():
            # A writer holding the grants table makes every read wait, as a stuck
            # migration or a long DDL would.
            locker.execute(text("LOCK TABLE grants IN ACCESS EXCLUSIVE MODE"))
            out = PgRetriever(slow, HashEmbedder(), world.keys).retrieve(ctx("alice"), QUESTION)
    finally:
        slow.dispose()
    assert out == PolicyFailure(FailureCause.TIMEOUT)


class _BrokenKeys(EphemeralKeyProvider):
    def unwrap(self, wrapped: WrappedKey) -> bytes:
        raise KeyProviderError("key service unavailable")


def test_unreadable_ciphertext_is_partial_read(world: World) -> None:
    world.doc("Troponin note.", readers=("alice",))
    out = PgRetriever(world.engine, HashEmbedder(), _BrokenKeys()).retrieve(ctx("alice"), QUESTION)
    assert out == PolicyFailure(FailureCause.PARTIAL_READ)
