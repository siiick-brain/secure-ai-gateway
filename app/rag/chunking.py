"""Split document text into chunks on paragraph boundaries."""

from __future__ import annotations

import re

MAX_CHUNK_CHARS = 800
_SENTENCE_END = re.compile(r"(?<=[.!?])\s+")


def chunk_text(text: str) -> list[str]:
    chunks: list[str] = []
    for para in re.split(r"\n\s*\n", text):
        para = " ".join(para.split())
        if not para:
            continue
        if len(para) <= MAX_CHUNK_CHARS:
            chunks.append(para)
            continue
        current = ""
        for sentence in _SENTENCE_END.split(para):
            if current and len(current) + len(sentence) + 1 > MAX_CHUNK_CHARS:
                chunks.append(current)
                current = sentence
            else:
                current = f"{current} {sentence}".strip()
        if current:
            chunks.append(current)
    return chunks
