"""Offline citation support evaluator (C6 part b).

A deterministic lexical entailment heuristic: a claim is supported when the cited
passages together cover most of its content words, every number in the claim
appears in them and each cited passage contributes at least one claim word. It
cannot judge paraphrase or negation, which is acceptable for an offline measure of
the deterministic backend; it is never a runtime gate.
"""

from __future__ import annotations

import re
from collections.abc import Sequence

COVERAGE_MIN = 0.8

_TOKEN = re.compile(r"\d+(?:\.\d+)?|[a-z][a-z0-9]*")
_NUMBER = re.compile(r"\d+(?:\.\d+)?")
_STOP = frozenset(
    "a an and are as at be been but by did do does for from had has have he her his "
    "i in is it its of on or she so that the their them then there they this to was "
    "were what when which who why will with after before also than".split()
)


def _stem(token: str) -> str:
    for suffix in ("ing", "ed", "es", "s"):
        if len(token) > len(suffix) + 2 and token.endswith(suffix):
            return token[: -len(suffix)]
    return token


def content_tokens(text: str) -> set[str]:
    return {_stem(t) for t in _TOKEN.findall(text.lower()) if t not in _STOP}


def citation_support(claim: str, passages: Sequence[str]) -> bool:
    claim_tokens = content_tokens(claim)
    if not claim_tokens or not passages:
        return False
    per_passage = [content_tokens(p) for p in passages]
    if any(not (claim_tokens & tokens) for tokens in per_passage):
        return False  # a cited passage that shares nothing with the claim is irrelevant
    covered = set().union(*per_passage)
    numbers = {t for t in claim_tokens if _NUMBER.fullmatch(t)}
    if not numbers <= covered:
        return False
    return len(claim_tokens & covered) / len(claim_tokens) >= COVERAGE_MIN
