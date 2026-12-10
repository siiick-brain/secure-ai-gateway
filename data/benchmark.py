"""The C4 benchmark fixture, built in memory from a fixed seed.

100,000 chunks: 10,000 synthetic records of ten chunks each, 9,000 records in
tenant t1 and 1,000 in t2. One benchmark user per selectivity level can read
exactly that many t1 chunks. The grant plan also holds rows the ACL predicate must
reject (revoked grants, a group in the token without a membership row, a membership
without the group in the token, a t1 grant row that names a t2 record and a pending
revision), so a leak in any branch of the predicate changes the measured counts.

Nothing here touches a database. The loader lives with the tests.
"""

from __future__ import annotations

import hashlib
import random
import re
from dataclasses import dataclass, field
from functools import cache

import numpy as np
import numpy.typing as npt

from data.synthetic import DEFAULT_SEED, SECTIONS, generate_records

DIM = 384
RECORDS = 10_000
CHUNKS_PER_RECORD = len(SECTIONS)
T1_RECORDS = 9_000
LEVELS = (0, 3, 100, 1_000, 10_000, 50_000)
QUERIES_PER_LEVEL = 500
QUERY_NOISE_SIGMA = 0.05
# Query mix per level: near a readable chunk, near a forbidden chunk, random.
READABLE_QUERIES = 300
FORBIDDEN_QUERIES = 150
RANDOM_QUERIES = 50

# Words every chunk carries add one shared direction to every vector and nothing
# else, so they are left out of the embedding.
_FILLER = frozenset({"record", "section", "condition", "findings", "entry", "pt"})
_TOKEN = re.compile(r"[a-z0-9]+")
# A real encoder places the chunks of one record close together because they share
# the patient and the episode. The record code stands in for that shared context.
# With every token weighted equally the chunks of a record sit no closer than
# strangers, the vectors have no structure an index can learn and the benchmark
# measures noise instead of the retriever.
_RECORD_CODE = re.compile(r"\d{6}")
RECORD_CODE_WEIGHT = 3.0
# Sentence encoders put text on a manifold of far fewer dimensions than they
# emit. Token directions are drawn in LATENT_DIM dimensions and mapped into DIM by
# one fixed orthonormal projection. Independent directions in all 384 dimensions
# would make every unrelated pair nearly orthogonal, a flat background no
# approximate index can rank and no real encoder produces.
LATENT_DIM = 32

Vectors = npt.NDArray[np.float32]


def _unit(v: npt.NDArray[np.float64]) -> npt.NDArray[np.float64]:
    norm = float(np.linalg.norm(v))
    return v / norm if norm > 0 else v


@cache
def _projection(seed: int) -> npt.NDArray[np.float64]:
    """DIM x LATENT_DIM with orthonormal columns, so projecting keeps lengths."""
    rng = np.random.default_rng(seed)
    q, _ = np.linalg.qr(rng.standard_normal((DIM, LATENT_DIM)))
    return q


@cache
def _token_vector(token: str, seed: int) -> npt.NDArray[np.float64]:
    digest = hashlib.sha256(f"{seed}:{token}".encode()).digest()
    rng = np.random.default_rng(int.from_bytes(digest[:8], "big"))
    weight = RECORD_CODE_WEIGHT if _RECORD_CODE.fullmatch(token) else 1.0
    return weight * (_projection(seed) @ _unit(rng.standard_normal(LATENT_DIM)))


def fake_embedding(text: str, seed: int = DEFAULT_SEED) -> npt.NDArray[np.float64]:
    """A unit vector that depends only on the text and the seed.

    Each token maps to a random direction drawn from a hash of the token; the chunk
    vector is their weighted, normalized sum. Texts that share words point the same
    way, and the record code, weighted up and unique to each record, keeps the chunks
    of one record together and any two chunks from colliding.
    """
    total = np.zeros(DIM)
    for token in _tokens(text):
        total += _token_vector(token, seed)
    if not total.any():
        total[0] = 1.0
    return _unit(total)


def _tokens(text: str) -> list[str]:
    return [t for t in _TOKEN.findall(text.lower()) if t not in _FILLER]


def fake_embeddings(texts: list[str], seed: int = DEFAULT_SEED, batch: int = 5_000) -> Vectors:
    """fake_embedding for many texts at once, as float32 rows."""
    vocab: dict[str, int] = {}
    token_ids = [[vocab.setdefault(t, len(vocab)) for t in _tokens(text)] for text in texts]
    # The last table row is zero and pads short token lists.
    table = np.zeros((len(vocab) + 1, DIM))
    for token, index in vocab.items():
        table[index] = _token_vector(token, seed)
    width = max((len(row) for row in token_ids), default=0)
    padded = np.full((len(texts), width), len(vocab), dtype=np.int64)
    for i, row in enumerate(token_ids):
        padded[i, : len(row)] = row
    out = np.empty((len(texts), DIM), dtype=np.float32)
    for start in range(0, len(texts), batch):
        ids = padded[start : start + batch]
        sums = np.zeros((len(ids), DIM))
        for column in range(width):
            sums += table[ids[:, column]]
        empty = ~sums.any(axis=1)
        sums[empty, 0] = 1.0
        out[start : start + len(ids)] = sums / np.linalg.norm(sums, axis=1, keepdims=True)
    return out


@dataclass(frozen=True, slots=True)
class ChunkPlan:
    record: int
    revision: int
    ordinal: int
    text: str


@dataclass(frozen=True, slots=True)
class GrantPlan:
    record: int
    principal_kind: str  # "user" or "group"
    principal: str
    tenant: str
    revoked: bool = False


@dataclass(frozen=True, slots=True)
class BenchUser:
    name: str
    level: int
    token_groups: frozenset[str]


@dataclass
class Fixture:
    seed: int
    record_tenant: list[str]
    record_active_revision: list[int]
    chunks: list[ChunkPlan]
    embeddings: Vectors
    users: list[BenchUser]
    # Every principal that is not a benchmark user, so grants have somewhere to point.
    other_users: list[str]
    memberships: dict[str, set[str]]  # group -> user names
    grants: list[GrantPlan]
    eligible: dict[str, frozenset[int]] = field(default_factory=dict)  # user -> chunk indexes

    def user(self, level: int) -> BenchUser:
        return next(u for u in self.users if u.level == level)


def _tenant(record: int) -> str:
    return "t1" if record < T1_RECORDS else "t2"


def _plan_chunks(seed: int, three_chunk_record: int) -> tuple[list[ChunkPlan], list[int]]:
    chunks: list[ChunkPlan] = []
    active = [1] * RECORDS
    for index, rec in enumerate(generate_records(RECORDS, seed)):
        if index == three_chunk_record:
            # Three published chunks plus seven of a revision that is still being
            # written. The seven are invisible to everyone until the flip (C3).
            chunks.extend(ChunkPlan(index, 1, o, rec.sections[o]) for o in range(3))
            chunks.extend(ChunkPlan(index, 2, o, rec.sections[3 + o]) for o in range(7))
        else:
            chunks.extend(ChunkPlan(index, 1, o, text) for o, text in enumerate(rec.sections))
    return chunks, active


def _plan_grants(
    rng: random.Random, three_chunk_record: int
) -> tuple[list[BenchUser], list[str], dict[str, set[str]], list[GrantPlan]]:
    t1 = [r for r in range(T1_RECORDS) if r != three_chunk_record]
    t2 = list(range(T1_RECORDS, RECORDS))
    grants: list[GrantPlan] = []
    memberships: dict[str, set[str]] = {}

    def user_grants(
        name: str, records: list[int], tenant: str = "t1", revoked: bool = False
    ) -> None:
        grants.extend(GrantPlan(r, "user", name, tenant, revoked) for r in records)

    def group_grants(group: str, records: list[int]) -> None:
        grants.extend(GrantPlan(r, "group", group, "t1") for r in records)

    users = [
        BenchUser("bench-0", 0, frozenset()),
        BenchUser("bench-3", 3, frozenset()),
        BenchUser("bench-100", 100, frozenset()),
        BenchUser("bench-1000", 1_000, frozenset()),
        BenchUser("bench-10000", 10_000, frozenset({"cohort-10k", "ghost-10k"})),
        BenchUser("bench-50000", 50_000, frozenset({"cohort-50k"})),
    ]

    # bench-0 holds only grants that must not count.
    user_grants("bench-0", rng.sample(t1, 20), revoked=True)
    user_grants("bench-0", rng.sample(t2, 5))  # a t1 grant row naming t2 records

    user_grants("bench-3", [three_chunk_record])

    picked = rng.sample(t1, 20)
    user_grants("bench-100", picked[:10])
    user_grants("bench-100", picked[10:], revoked=True)
    user_grants("bench-100", rng.sample(t2, 5))

    user_grants("bench-1000", rng.sample(t1, 100))

    # In the token and a member: counts.
    memberships["cohort-10k"] = {"bench-10000"}
    group_grants("cohort-10k", rng.sample(t1, 1_000))
    # In the token but no membership row, as after a SCIM removal: must not count.
    memberships["ghost-10k"] = set()
    group_grants("ghost-10k", rng.sample(t1, 200))
    # A member but not in the token: must not count.
    memberships["stale-10k"] = {"bench-10000"}
    group_grants("stale-10k", rng.sample(t1, 200))

    cohort = rng.sample(t1, 5_000)
    memberships["cohort-50k"] = {"bench-50000"}
    group_grants("cohort-50k", cohort)
    # Direct grants that overlap the group grants must not double count.
    user_grants("bench-50000", cohort[:300])
    user_grants("bench-50000", rng.sample(t2, 20))

    others = [f"other-{i:02d}" for i in range(20)]
    for name in others:
        user_grants(name, rng.sample(t1, 300))
    for name in others[:4]:
        user_grants(name, rng.sample(t2, 300), tenant="t2")
    return users, others, memberships, grants


def _eligible(fixture: Fixture, user: BenchUser) -> frozenset[int]:
    """Independent restatement of the C3/C4 predicate, used as the test oracle."""
    readable: set[int] = set()
    for g in fixture.grants:
        if g.revoked or g.tenant != "t1" or fixture.record_tenant[g.record] != "t1":
            continue
        if g.principal_kind == "user" and g.principal == user.name:
            readable.add(g.record)
        if (
            g.principal_kind == "group"
            and g.principal in user.token_groups
            and user.name in fixture.memberships.get(g.principal, set())
        ):
            readable.add(g.record)
    return frozenset(
        i
        for i, c in enumerate(fixture.chunks)
        if c.record in readable and c.revision == fixture.record_active_revision[c.record]
    )


@cache
def build_fixture(seed: int = DEFAULT_SEED) -> Fixture:
    rng = random.Random(seed)  # noqa: S311  # reproducible fixture, not a secret
    three_chunk_record = rng.randrange(T1_RECORDS)
    chunks, active = _plan_chunks(seed, three_chunk_record)
    users, others, memberships, grants = _plan_grants(rng, three_chunk_record)
    embeddings = fake_embeddings([c.text for c in chunks], seed)
    fixture = Fixture(
        seed=seed,
        record_tenant=[_tenant(r) for r in range(RECORDS)],
        record_active_revision=active,
        chunks=chunks,
        embeddings=embeddings,
        users=users,
        other_users=others,
        memberships=memberships,
        grants=grants,
    )
    fixture.eligible = {u.name: _eligible(fixture, u) for u in users}
    return fixture


@dataclass(frozen=True, slots=True)
class QuerySet:
    vectors: Vectors
    kinds: tuple[str, ...]  # "readable", "forbidden" or "random"


def build_queries(fixture: Fixture, user: BenchUser) -> QuerySet:
    """500 queries for one level. A level with nothing readable draws the readable
    share from forbidden chunks instead, which is the adversarial case anyway."""
    rng = np.random.default_rng(fixture.seed + user.level)
    eligible = sorted(fixture.eligible[user.name])
    forbidden = np.setdiff1d(np.arange(len(fixture.chunks)), eligible)
    readable_kind = "readable" if eligible else "forbidden"
    kinds = (
        [readable_kind] * READABLE_QUERIES
        + ["forbidden"] * FORBIDDEN_QUERIES
        + ["random"] * RANDOM_QUERIES
    )
    rng.shuffle(kinds)
    vectors = np.empty((len(kinds), DIM), dtype=np.float32)
    for i, kind in enumerate(kinds):
        if kind == "random":
            vectors[i] = _unit(rng.standard_normal(DIM))
            continue
        pool = eligible if kind == "readable" else forbidden
        source = fixture.embeddings[int(pool[rng.integers(len(pool))])].astype(np.float64)
        vectors[i] = _unit(source + rng.normal(0.0, QUERY_NOISE_SIGMA, DIM))
    return QuerySet(vectors, tuple(kinds))
