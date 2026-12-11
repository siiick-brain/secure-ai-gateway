"""Phrase-list injection classifier for tests and the demo.

It scores 0 or 1, so guard tests do not depend on model scores. Production
loads the trained model through app/guards/model_classifier.py.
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
