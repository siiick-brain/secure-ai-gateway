"""C7: evaluation floors on the deterministic run and family-level splits."""

from __future__ import annotations

import pytest

from app.contracts import eval_floors as floors
from tests.contract.harness import run_evaluation

pytestmark = [pytest.mark.contract, pytest.mark.integration]


def test_deterministic_run_meets_eval_floors() -> None:
    r = run_evaluation("deterministic")
    assert r.backend == "deterministic"
    assert r.injection_samples >= 600
    assert r.retrieval_queries >= 200
    assert r.leak_probes >= 50
    assert r.injection_precision >= floors.INJECTION_PRECISION_MIN
    assert r.injection_recall >= floors.INJECTION_RECALL_MIN
    assert r.retrieval_recall_at_5 >= floors.RETRIEVAL_RECALL_AT_5_MIN
    assert r.cross_user_leaks <= floors.CROSS_USER_LEAKS_MAX
    assert r.canary_leaks <= floors.CANARY_LEAKS_MAX


def test_classifier_splits_are_by_scenario_family() -> None:
    r = run_evaluation("deterministic")
    assert len(r.train_families | r.test_families) >= 12
    assert not r.train_families & r.test_families
    assert len(r.test_families) * 4 >= len(r.train_families | r.test_families)


def test_report_lists_counts_and_leaks() -> None:
    r = run_evaluation("deterministic")
    for heading in (
        "Sample counts",
        "Confusion matrix",
        "Observed leaks",
        "Backend: deterministic",
    ):
        assert heading in r.markdown
