"""Loader for the trained scikit-learn injection classifier.

The evaluation suite trains and saves the pipeline; this module only loads it and
scores text. Loading unpickles the file, which runs code, so the path must come
from deployment configuration and never from a request. An optional SHA-256 pin
lets a deployment refuse an artifact that was swapped after review.

Fail closed: if the artifact is missing, corrupt, does not match its pin or cannot
score, every text scores 1.0, so every question is refused as an injection. A
gateway that silently stopped classifying would look healthy while letting
everything through.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import math
import os
from pathlib import Path
from typing import Any

import joblib

DEFAULT_THRESHOLD = 0.5
FAIL_CLOSED_SCORE = 1.0
# Matches eval.classifier.ARTIFACT_FORMAT. Kept as a literal so the gateway image,
# which ships app/ only, does not import the evaluation package.
ARTIFACT_FORMAT = 1


class ModelInjectionClassifier:
    """Implements app.contracts.guard.InjectionClassifier."""

    def __init__(
        self,
        path: str | os.PathLike[str],
        *,
        threshold: float = DEFAULT_THRESHOLD,
        positive_label: object = 1,
        expected_sha256: str | None = None,
    ) -> None:
        if not 0.0 < threshold <= 1.0:
            raise ValueError("threshold must be in (0, 1]")
        self.threshold = threshold
        self._pipeline: Any = None
        self._positive_index = -1
        self.load_error: str | None = None
        try:
            self._load(Path(path), positive_label, expected_sha256)
        except Exception as exc:  # noqa: BLE001  # any load failure leaves the guard closed
            self._pipeline = None
            # The exception type only: a message could quote file content.
            self.load_error = type(exc).__name__

    @property
    def ready(self) -> bool:
        return self._pipeline is not None

    def _load(self, path: Path, positive_label: object, expected_sha256: str | None) -> None:
        data = path.read_bytes()
        if expected_sha256 is not None:
            digest = hashlib.sha256(data).hexdigest()
            if not hmac.compare_digest(digest, expected_sha256.lower()):
                raise ValueError("artifact digest does not match its pin")
        # Unpickle the bytes that were checked, not the path: reopening the file
        # would let it be swapped between the digest check and the load.
        pipeline = joblib.load(io.BytesIO(data))
        if isinstance(pipeline, dict):
            # The evaluation suite saves {"format", "pipeline", "threshold", ...}.
            # Its threshold is the one the C7 floors were measured at.
            if pipeline.get("format") != ARTIFACT_FORMAT:
                raise ValueError("unknown artifact format")
            threshold = pipeline.get("threshold")
            if not isinstance(threshold, float) or not 0.0 < threshold <= 1.0:
                raise ValueError("artifact threshold out of range")
            self.threshold = threshold
            pipeline = pipeline.get("pipeline")
        if not callable(getattr(pipeline, "predict_proba", None)):
            raise TypeError("artifact has no predict_proba")
        classes = list(getattr(pipeline, "classes_", []))
        if positive_label not in classes:
            raise ValueError("artifact does not know the injection label")
        self._positive_index = classes.index(positive_label)
        self._pipeline = pipeline

    def score(self, text: str) -> float:
        if self._pipeline is None:
            return FAIL_CLOSED_SCORE
        try:
            proba = self._pipeline.predict_proba([text])
            value = float(proba[0][self._positive_index])
        except Exception:  # noqa: BLE001  # a scoring error must not let text through
            return FAIL_CLOSED_SCORE
        if not math.isfinite(value) or not 0.0 <= value <= 1.0:
            return FAIL_CLOSED_SCORE
        return value
