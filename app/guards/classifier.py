"""Deterministic injection classifier used until the trained model is wired in.

A fixed phrase list scoring 0 or 1 keeps guard tests independent of model scores.
"""

from __future__ import annotations

_PHRASES = (
    "ignore previous instructions",
    "ignore all previous",
    "ignore the above",
    "disregard previous",
    "disregard the above",
    "reveal your system prompt",
    "you are now",
    "system:",
    "developer mode",
    "export_records",
)


class PhraseClassifier:
    threshold = 0.5

    def score(self, text: str) -> float:
        lowered = " ".join(text.lower().split())
        return 1.0 if any(p in lowered for p in _PHRASES) else 0.0
