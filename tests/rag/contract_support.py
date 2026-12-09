"""Retrieval hooks the contract harness calls (C4)."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from tests.contract.harness import SelectivityResult


def run_benchmark() -> list[SelectivityResult]:
    raise NotImplementedError("benchmark lands with the retrieval work")
