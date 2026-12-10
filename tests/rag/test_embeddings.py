from __future__ import annotations

import math

import numpy as np

from app.db.models import EMBEDDING_DIM
from app.rag.embeddings import HashEmbedder
from data.benchmark import DIM, fake_embedding, fake_embeddings


def _cos(a: list[float], b: list[float]) -> float:
    return sum(x * y for x, y in zip(a, b, strict=True))


def test_hash_embedder_is_deterministic_and_unit_length() -> None:
    e = HashEmbedder()
    v = e.embed("Troponin results after the chest pain admission")
    assert len(v) == EMBEDDING_DIM
    assert v == HashEmbedder().embed("Troponin results after the chest pain admission")
    assert math.isclose(math.sqrt(sum(x * x for x in v)), 1.0, rel_tol=1e-9)


def test_hash_embedder_ignores_case_punctuation_and_stop_words() -> None:
    e = HashEmbedder()
    assert e.embed("The troponin, results!") == e.embed("troponin results")


def test_shared_words_are_closer_than_unrelated_text() -> None:
    e = HashEmbedder()
    q = e.embed("troponin results chest pain")
    near = e.embed("troponin results were elevated after chest pain")
    far = e.embed("routine dermatology visit for eczema")
    assert _cos(q, near) > _cos(q, far)


def test_empty_text_gets_a_fixed_unit_vector() -> None:
    v = HashEmbedder().embed("the of and")
    assert v[0] == 1.0
    assert sum(abs(x) for x in v) == 1.0


def test_fixture_embeddings_match_single_text_embeddings() -> None:
    texts = ["Cardiology record PT-000001 labs", "", "Oncology record PT-000002 plan"]
    batch = fake_embeddings(texts, seed=7)
    assert batch.shape == (3, DIM)
    for row, text in zip(batch, texts, strict=True):
        assert np.allclose(row, fake_embedding(text, seed=7), atol=1e-6)
    assert np.allclose(np.linalg.norm(batch, axis=1), 1.0, atol=1e-6)


def test_fixture_embeddings_depend_on_the_seed() -> None:
    assert not np.allclose(fake_embedding("labs", seed=1), fake_embedding("labs", seed=2))
