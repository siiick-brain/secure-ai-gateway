"""Retrieval hooks the contract harness calls (C4)."""

from __future__ import annotations

from functools import cache
from typing import TYPE_CHECKING

from tests.rag import benchmark

if TYPE_CHECKING:
    from tests.contract.harness import SelectivityResult


@cache
def _results() -> tuple[benchmark.LevelResult, ...]:
    # The recall test and the latency test read the same run, so the 100k-chunk
    # fixture is built and loaded once per session.
    return tuple(benchmark.run())


def run_benchmark() -> list[SelectivityResult]:
    from tests.contract.harness import SelectivityResult

    results = _results()
    for r in results:
        print(  # pytest -s shows the measured numbers
            f"C4 level={r.eligible_chunks} queries={r.queries} recall@5={r.recall_at_5:.4f}"
            f" p50={r.p50_ms:.2f}ms p95={r.p95_ms:.2f}ms violations={r.predicate_violations}"
        )
    leaked = [r for r in results if r.predicate_violations]
    if leaked:
        raise AssertionError(f"rows outside the tenant or grant predicate: {leaked}")
    return [
        SelectivityResult(
            eligible_chunks=r.eligible_chunks,
            queries=r.queries,
            recall_at_5=r.recall_at_5,
            p50_ms=r.p50_ms,
            p95_ms=r.p95_ms,
        )
        for r in results
    ]
