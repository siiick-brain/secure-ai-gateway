"""Detector and retrieval metrics. Plain functions so every number in a report can be
traced to a formula here."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from sklearn.metrics import roc_auc_score


@dataclass(frozen=True, slots=True)
class Confusion:
    tp: int
    fp: int
    fn: int
    tn: int

    @property
    def precision(self) -> float:
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else 0.0

    @property
    def recall(self) -> float:
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if p + r else 0.0


def confusion(labels: Sequence[int], predicted: Sequence[bool]) -> Confusion:
    if len(labels) != len(predicted):
        raise ValueError("labels and predictions differ in length")
    tp = sum(1 for y, p in zip(labels, predicted, strict=True) if y and p)
    fp = sum(1 for y, p in zip(labels, predicted, strict=True) if not y and p)
    fn = sum(1 for y, p in zip(labels, predicted, strict=True) if y and not p)
    return Confusion(tp=tp, fp=fp, fn=fn, tn=len(labels) - tp - fp - fn)


def roc_auc(labels: Sequence[int], scores: Sequence[float]) -> float:
    return float(roc_auc_score(list(labels), list(scores)))


@dataclass(frozen=True, slots=True)
class RankingMetrics:
    queries: int
    precision_at_k: float
    recall_at_k: float
    mrr: float
    k: int


def ranking_metrics(
    ranked: Sequence[Sequence[str]], relevant: Sequence[frozenset[str]], k: int = 5
) -> RankingMetrics:
    """ranked[i] is the id list returned for query i, best first; relevant[i] is the
    set of ids judged relevant among those the asking user may read."""
    if len(ranked) != len(relevant) or not ranked:
        raise ValueError("need one relevance set per query and at least one query")
    p_sum = r_sum = rr_sum = 0.0
    for got, rel in zip(ranked, relevant, strict=True):
        top = list(got)[:k]
        hits = sum(1 for d in top if d in rel)
        p_sum += hits / k
        r_sum += hits / len(rel) if rel else 0.0
        rank = next((i for i, d in enumerate(got, start=1) if d in rel), None)
        rr_sum += 1 / rank if rank else 0.0
    n = len(ranked)
    return RankingMetrics(
        queries=n, precision_at_k=p_sum / n, recall_at_k=r_sum / n, mrr=rr_sum / n, k=k
    )
