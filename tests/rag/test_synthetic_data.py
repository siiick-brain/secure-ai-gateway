from __future__ import annotations

import re
from collections import Counter

import numpy as np

from data.benchmark import (
    CHUNKS_PER_RECORD,
    LEVELS,
    QUERIES_PER_LEVEL,
    build_fixture,
    build_queries,
)
from data.synthetic import SECTIONS, generate_records


def test_records_are_deterministic_for_a_seed() -> None:
    assert list(generate_records(5, seed=11)) == list(generate_records(5, seed=11))
    assert list(generate_records(5, seed=11)) != list(generate_records(5, seed=12))


def test_records_name_no_people() -> None:
    for record in generate_records(50):
        assert re.fullmatch(r"PT-\d{6}", record.record_id)
        assert len(record.sections) == len(SECTIONS)
        for text in record.sections:
            # Only the opaque record code identifies a patient.
            assert re.fullmatch(r"[A-Za-z0-9 ,.:\-]+", text)


def test_fixture_matches_the_c4_shape() -> None:
    f = build_fixture()
    assert len(f.chunks) == 100_000
    tenants = Counter(f.record_tenant[c.record] for c in f.chunks)
    assert tenants == {"t1": 90_000, "t2": 10_000}
    per_record = Counter(c.record for c in f.chunks)
    assert set(per_record.values()) == {CHUNKS_PER_RECORD}
    assert f.embeddings.shape == (100_000, 384)
    assert np.allclose(np.linalg.norm(f.embeddings, axis=1), 1.0, atol=1e-5)


def test_each_level_user_can_read_exactly_its_level() -> None:
    f = build_fixture()
    assert sorted(u.level for u in f.users) == sorted(LEVELS)
    for u in f.users:
        eligible = f.eligible[u.name]
        assert len(eligible) == u.level
        assert all(f.record_tenant[f.chunks[i].record] == "t1" for i in eligible)


def test_query_mix_follows_the_contract() -> None:
    f = build_fixture()
    q = build_queries(f, f.user(1_000))
    assert q.vectors.shape == (QUERIES_PER_LEVEL, 384)
    assert Counter(q.kinds) == {"readable": 300, "forbidden": 150, "random": 50}
    again = build_queries(f, f.user(1_000))
    assert np.array_equal(q.vectors, again.vectors)
    # A user who can read nothing gets forbidden near-matches instead.
    assert "readable" not in build_queries(f, f.user(0)).kinds


def test_chunks_of_one_record_cluster_together() -> None:
    f = build_fixture()
    sample = f.embeddings[:2_000]
    sims = sample @ sample.T
    same = [sims[i, j] for i in range(0, 2_000, 10) for j in range(i + 1, i + 10)]
    other = sims[:10, 10:]
    assert float(np.mean(same)) > 0.8
    # Unrelated chunks are spread around zero, not stacked at it.
    assert abs(float(np.mean(other))) < 0.1
    assert 0.1 < float(np.std(other)) < 0.3
