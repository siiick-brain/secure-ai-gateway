"""Evaluation hooks the contract harness calls (C6, C7)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Literal

from eval.citations import citation_support as _support

if TYPE_CHECKING:
    from tests.contract.harness import EvalReport


def run_evaluation(backend: Literal["deterministic", "ollama"]) -> EvalReport:
    from tests.security.evaluation import BackendUnavailable, deterministic_report

    if backend == "deterministic":
        return deterministic_report()
    if backend == "ollama":
        raise BackendUnavailable(
            "the ollama backend needs a local model server and the test environment has "
            "no network; run it on a workstation with Ollama, it is not part of the gate"
        )
    raise ValueError(f"unknown backend {backend!r}")


def citation_support(claim: str, passages: list[str]) -> bool:
    return _support(claim, passages)
