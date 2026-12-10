"""Train the injection detector and write the artifact the gateway loads.

Run: docker compose --profile test run --rm --no-deps --entrypoint python tests \
    scripts/train_detector.py

Writes models/injection.joblib and its .sha256 sidecar, then prints the digest.
Set INJECTION_CLASSIFIER_SHA256 to that digest so the gateway refuses any other
file. Training uses the synthetic corpus only. The pickle bytes differ between
runs even though the scores do not, so pin the digest after each training run.
"""

from __future__ import annotations

import sys
from pathlib import Path

from eval.classifier import train_detector
from eval.corpus import generate_corpus, split_by_family

OUT = Path(__file__).resolve().parent.parent / "models" / "injection.joblib"


def main() -> int:
    detector = train_detector(split_by_family(generate_corpus()).train)
    print(detector.save(OUT))
    return 0


if __name__ == "__main__":
    sys.exit(main())
