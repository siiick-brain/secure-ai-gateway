"""Load the C4 fixture into a throwaway database and measure every level.

The benchmark database is cloned from the migrated template, so it has the
production schema and the production HNSW index definition. The index is dropped
before the bulk load and rebuilt from the same SQLAlchemy Index object afterwards,
because a bulk build is minutes faster than 100,000 incremental inserts and yields
the same index. Nothing outside the benchmark database changes.
"""

from __future__ import annotations

import hashlib
import os
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import numpy as np
from pgvector.psycopg import register_vector
from sqlalchemy import Engine, Index, func, insert, select, text
from sqlalchemy.orm import Session

from app.contracts.identity import UserContext
from app.db.models import Chunk, Document, Grant, Group, GroupMember, KeyVersion, User
from app.rag.acl import active_user_id_query
from app.rag.retriever import TOP_K, exact_search, search_candidates
from data.benchmark import BenchUser, Fixture, build_fixture, build_queries
from tests.rag.database_clone import cloned_database

HNSW_INDEX = "chunks_embedding_hnsw"
# Session-local and only for the index build in the benchmark database.
BUILD_MAINTENANCE_WORK_MEM = "512MB"


@dataclass(frozen=True)
class LevelResult:
    eligible_chunks: int
    queries: int
    recall_at_5: float
    p50_ms: float
    p95_ms: float
    predicate_violations: int


def _uuid(seed: int, kind: str, index: int) -> uuid.UUID:
    digest = hashlib.sha256(f"{seed}:{kind}:{index}".encode()).digest()
    return uuid.UUID(bytes=digest[:16], version=4)


def _context(user: BenchUser) -> UserContext:
    return UserContext(
        user_id=f"sub-{user.name}", tenant="t1", groups=user.token_groups, roles=frozenset()
    )


def _hnsw_index() -> Index:
    return next(i for i in Chunk.metadata.tables["chunks"].indexes if i.name == HNSW_INDEX)


def load(engine: Engine, fixture: Fixture) -> dict[int, uuid.UUID]:
    """Write the fixture. Returns chunk index -> chunk id."""
    seed = fixture.seed
    user_ids = {u.name: _uuid(seed, "user", i) for i, u in enumerate(fixture.users)}
    user_ids |= {n: _uuid(seed, "other", i) for i, n in enumerate(fixture.other_users)}
    group_ids = {g: _uuid(seed, "group", i) for i, g in enumerate(sorted(fixture.memberships))}
    doc_ids = [_uuid(seed, "doc", i) for i in range(len(fixture.record_tenant))]
    chunk_ids = {i: _uuid(seed, "chunk", i) for i in range(len(fixture.chunks))}

    with Session(engine) as s, s.begin():
        s.add(KeyVersion(version=1, label="bench-kek", status="active"))
        s.flush()
        s.execute(
            insert(User),
            [
                {"id": uid, "tenant": "t1", "user_name": name, "external_id": f"sub-{name}"}
                for name, uid in user_ids.items()
            ],
        )
        s.execute(
            insert(Group),
            [{"id": gid, "tenant": "t1", "display_name": g} for g, gid in group_ids.items()],
        )
        members = [
            {"group_id": group_ids[g], "user_id": user_ids[u]}
            for g, names in fixture.memberships.items()
            for u in names
        ]
        if members:
            s.execute(insert(GroupMember), members)
        s.execute(
            insert(Document),
            [
                {
                    "id": doc_ids[i],
                    "tenant": tenant,
                    "classification": "restricted",
                    "title_ct": b"\x00",
                    "body_ct": b"\x00",
                    "dek_wrapped": b"\x00",
                    "kek_version": 1,
                    "active_revision": fixture.record_active_revision[i],
                }
                for i, tenant in enumerate(fixture.record_tenant)
            ],
        )
        revoked_at = datetime.now(UTC)
        s.execute(
            insert(Grant),
            [
                {
                    "tenant": g.tenant,
                    "document_id": doc_ids[g.record],
                    "principal_kind": g.principal_kind,
                    "principal_id": (
                        user_ids[g.principal]
                        if g.principal_kind == "user"
                        else group_ids[g.principal]
                    ),
                    "revoked_at": revoked_at if g.revoked else None,
                }
                for g in fixture.grants
            ],
        )

    with engine.begin() as conn:
        _hnsw_index().drop(conn)
    raw = engine.raw_connection()
    try:
        pg: Any = raw.driver_connection
        register_vector(pg)
        with pg.cursor() as cur:
            with cur.copy(
                "COPY chunks (id, document_id, tenant, revision, ordinal, classification,"
                " text_ct, embedding) FROM STDIN WITH (FORMAT BINARY)"
            ) as copy:
                copy.set_types(
                    ["uuid", "uuid", "varchar", "int4", "int4", "varchar", "bytea", "vector"]
                )
                for i, c in enumerate(fixture.chunks):
                    copy.write_row(
                        (
                            chunk_ids[i],
                            doc_ids[c.record],
                            fixture.record_tenant[c.record],
                            c.revision,
                            c.ordinal,
                            "restricted",
                            # Stands in for ciphertext. The benchmark times the
                            # retrieval SQL and never decrypts.
                            os.urandom(28 + len(c.text)),
                            fixture.embeddings[i],
                        )
                    )
        pg.commit()
    finally:
        raw.close()
    with engine.begin() as conn:
        # A serial build keeps the graph in backend memory. A parallel build puts
        # it in /dev/shm, which is 64 MB in a default container.
        for name, value in (
            ("maintenance_work_mem", BUILD_MAINTENANCE_WORK_MEM),
            ("max_parallel_maintenance_workers", "0"),
        ):
            conn.execute(select(func.set_config(name, value, True)))
        _hnsw_index().create(conn)
    with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
        # Fresh statistics and a set visibility map, as a long-lived table has.
        conn.execute(text("VACUUM ANALYZE"))
    return chunk_ids


def _search(engine: Engine, user: UserContext, vector: list[float]) -> list[uuid.UUID]:
    with Session(engine) as s, s.begin():
        user_id = s.execute(active_user_id_query(user)).scalar_one()
        return [r.id for r in search_candidates(s, user, user_id, vector, TOP_K)]


def _exact(engine: Engine, user: UserContext, vector: list[float]) -> list[uuid.UUID]:
    with Session(engine) as s, s.begin():
        user_id = s.execute(active_user_id_query(user)).scalar_one()
        return [r.id for r in exact_search(s, user, user_id, vector, TOP_K)]


def measure_level(
    engine: Engine, fixture: Fixture, chunk_ids: dict[int, uuid.UUID], bench: BenchUser
) -> LevelResult:
    user = _context(bench)
    allowed = {chunk_ids[i] for i in fixture.eligible[bench.name]}
    vectors = [v.tolist() for v in build_queries(fixture, bench).vectors]

    # Recall pass. The reference is exact search over the authorized rows only.
    recalls: list[float] = []
    violations = 0
    for vector in vectors:
        reference = set(_exact(engine, user, vector))
        got = _search(engine, user, vector)
        violations += sum(1 for chunk_id in got if chunk_id not in allowed)
        violations += sum(1 for chunk_id in reference if chunk_id not in allowed)
        if reference:
            recalls.append(len(reference & set(got)) / len(reference))
        else:
            recalls.append(1.0 if not got else 0.0)

    # Latency pass: one untimed warm-up over the query set, then the timed pass.
    # Each sample is the whole retrieval transaction, from the user lookup to the
    # last row of the plan.
    for vector in vectors:
        _search(engine, user, vector)
    samples: list[float] = []
    for vector in vectors:
        start = time.perf_counter()
        _search(engine, user, vector)
        samples.append((time.perf_counter() - start) * 1000.0)

    return LevelResult(
        eligible_chunks=len(allowed),
        queries=len(vectors),
        recall_at_5=float(np.mean(recalls)),
        p50_ms=float(np.percentile(samples, 50)),
        p95_ms=float(np.percentile(samples, 95)),
        predicate_violations=violations,
    )


def run() -> list[LevelResult]:
    fixture = build_fixture()
    with cloned_database("bench") as engine:
        chunk_ids = load(engine, fixture)
        return [measure_level(engine, fixture, chunk_ids, u) for u in fixture.users]
