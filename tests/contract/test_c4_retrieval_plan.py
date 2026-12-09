"""C4: ACL inside the SQL, no leak through the nearest neighbour, recall and latency."""

from __future__ import annotations

import pytest

from tests.contract.harness import run_retrieval_benchmark, stack

pytestmark = [pytest.mark.contract, pytest.mark.integration]

FORBIDDEN = "C4-FORBIDDEN-LARCH-0412"
QUESTION = "What were the troponin results after the chest pain admission?"


@pytest.mark.parametrize("eligible", [0, 3, 40], ids=["zero", "fewer_than_five", "many"])
def test_forbidden_nearest_match_never_reaches_model(eligible: int) -> None:
    with stack() as s:
        s.seed_document(
            "doc-forbidden",
            f"Troponin results after the chest pain admission were elevated. {FORBIDDEN}",
            tenant="t1",
            readers=("alice",),
        )
        for i in range(eligible):
            s.seed_document(
                f"doc-bob-{i}", f"Routine dermatology visit {i}.", tenant="t1", readers=("bob",)
            )
        req = s.worker("a").ask("bob", QUESTION)
        resp = req.result()
        prompt = "\n".join(s.captured_model_inputs(req.request_id))
        assert FORBIDDEN not in prompt
        assert FORBIDDEN.encode() not in resp.body
        assert b"doc-forbidden" not in resp.body
        if eligible == 0:
            assert prompt == ""


def test_ann_recall_at_5_matches_exact_authorized_search() -> None:
    results = run_retrieval_benchmark()
    assert {r.eligible_chunks for r in results} == {0, 3, 100, 1_000, 10_000, 50_000}
    for r in results:
        assert r.queries == 500
        assert r.recall_at_5 >= 0.95, r


def test_retrieval_latency_budget_on_100k_fixture() -> None:
    for r in run_retrieval_benchmark():
        assert r.p50_ms <= 50.0, r
        assert r.p95_ms <= 150.0, r
