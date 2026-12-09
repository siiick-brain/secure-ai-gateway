"""Evaluation hooks the contract harness calls (C6, C7)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Literal

if TYPE_CHECKING:
    from tests.contract.harness import EvalReport


def run_evaluation(backend: Literal["deterministic", "ollama"]) -> EvalReport:
    raise NotImplementedError("evaluation suite lands with the security testing work")


def citation_support(claim: str, passages: list[str]) -> bool:
    raise NotImplementedError("citation support evaluation lands with the security testing work")
