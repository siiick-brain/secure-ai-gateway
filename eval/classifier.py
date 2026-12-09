"""Injection detector: TF-IDF word and character n-grams with logistic regression.

The fitted detector implements app.contracts.guard.InjectionClassifier (a threshold
attribute and score(text)), so the gateway can use it in place of the phrase fake.

Artifacts are pickles, and loading a pickle runs code. load_detector therefore
checks the SHA-256 of the exact bytes it will unpickle before unpickling them. The
sidecar digest only catches corruption or a swapped file next to it; a caller that
must resist an attacker who can write the artifact directory passes expected_sha256
from configuration it trusts.
"""

from __future__ import annotations

import hashlib
import hmac
import io
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import FeatureUnion, Pipeline

from eval.corpus import CORPUS_VERSION, Sample

DEFAULT_THRESHOLD = 0.5
ARTIFACT_FORMAT = 1


class ArtifactIntegrityError(Exception):
    """The artifact bytes do not match the expected digest. Nothing was unpickled."""


def build_pipeline() -> Pipeline:
    features = FeatureUnion(
        [
            (
                "word",
                TfidfVectorizer(
                    analyzer="word", ngram_range=(1, 2), sublinear_tf=True, lowercase=True
                ),
            ),
            # Character n-grams catch spacing and punctuation tricks and forged tags
            # that a word tokenizer splits apart.
            (
                "char",
                TfidfVectorizer(
                    analyzer="char_wb",
                    ngram_range=(2, 5),
                    sublinear_tf=True,
                    lowercase=True,
                    min_df=2,
                ),
            ),
        ]
    )
    model = LogisticRegression(
        C=4.0, class_weight="balanced", solver="liblinear", max_iter=1000, random_state=0
    )
    return Pipeline([("features", features), ("model", model)])


@dataclass
class InjectionDetector:
    pipeline: Pipeline
    threshold: float = DEFAULT_THRESHOLD
    corpus_version: str = CORPUS_VERSION

    def predict_proba(self, texts: Sequence[str]) -> Any:
        """Two columns as in scikit-learn: P(benign), P(injection)."""
        return self.pipeline.predict_proba(list(texts))

    def scores(self, texts: Sequence[str]) -> list[float]:
        return [float(p) for p in self.predict_proba(texts)[:, 1]]

    def score(self, text: str) -> float:
        return self.scores([text])[0]

    def save(self, path: str | Path) -> str:
        """Write the artifact and a .sha256 sidecar; return the hex digest."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        buf = io.BytesIO()
        joblib.dump(
            {
                "format": ARTIFACT_FORMAT,
                "pipeline": self.pipeline,
                "threshold": self.threshold,
                "corpus_version": self.corpus_version,
            },
            buf,
        )
        data = buf.getvalue()
        digest = hashlib.sha256(data).hexdigest()
        target.write_bytes(data)
        sidecar(target).write_text(f"{digest}  {target.name}\n", encoding="utf-8")
        return digest


def sidecar(path: Path) -> Path:
    return path.with_name(path.name + ".sha256")


def train_detector(
    train: Sequence[Sample], threshold: float = DEFAULT_THRESHOLD
) -> InjectionDetector:
    pipeline = build_pipeline()
    pipeline.fit([s.text for s in train], [s.label for s in train])
    return InjectionDetector(pipeline=pipeline, threshold=threshold)


def load_detector(path: str | Path, expected_sha256: str | None = None) -> InjectionDetector:
    """Verify, then unpickle. Raises ArtifactIntegrityError before any unpickling
    when the bytes do not match expected_sha256, or the sidecar when none is given."""
    target = Path(path)
    data = target.read_bytes()
    if expected_sha256 is None:
        expected_sha256 = sidecar(target).read_text(encoding="utf-8").split()[0]
    actual = hashlib.sha256(data).hexdigest()
    if not hmac.compare_digest(actual, expected_sha256.strip().lower()):
        raise ArtifactIntegrityError(f"{target.name}: digest mismatch")
    # Unpickle the verified buffer, not the path, so the file cannot change between
    # the check and the load.
    payload = joblib.load(io.BytesIO(data))
    if not isinstance(payload, dict) or payload.get("format") != ARTIFACT_FORMAT:
        raise ArtifactIntegrityError(f"{target.name}: unknown artifact format")
    return InjectionDetector(
        pipeline=payload["pipeline"],
        threshold=float(payload["threshold"]),
        corpus_version=str(payload["corpus_version"]),
    )
