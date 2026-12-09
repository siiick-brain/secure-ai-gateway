"""Deterministic embeddings for tests and CI.

Feature hashing over word tokens: texts that share words land close together, so
"best semantic match" scenarios behave predictably without a model download.
"""

from __future__ import annotations

import hashlib
import math
import re
from typing import Protocol

from app.db.models import EMBEDDING_DIM

_TOKEN = re.compile(r"[a-z0-9]+")
_STOP = frozenset(
    "a an and are as at be by did do does for from had has have in is it of on or "
    "the to was were what when which who why with".split()
)


class Embedder(Protocol):
    def embed(self, text: str) -> list[float]: ...


class HashEmbedder:
    def embed(self, text: str) -> list[float]:
        vec = [0.0] * EMBEDDING_DIM
        for token in _TOKEN.findall(text.lower()):
            if token in _STOP:
                continue
            digest = hashlib.sha256(token.encode()).digest()
            index = int.from_bytes(digest[:4], "big") % EMBEDDING_DIM
            vec[index] += 1.0 if digest[4] & 1 else -1.0
        norm = math.sqrt(sum(v * v for v in vec))
        if norm == 0.0:
            # Cosine distance to a zero vector is undefined; give empty text a
            # fixed direction instead.
            vec[0] = 1.0
            return vec
        return [v / norm for v in vec]
