"""Evaluation report: one Markdown and one JSON document per backend (C7).

Leak entries name the probe, the place and the kind of marker that leaked, never
the leaked value itself, so the report is safe to share.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

from eval.corpus import Sample, Split
from eval.metrics import Confusion, RankingMetrics

LeakKind = Literal["cross_user", "canary"]


@dataclass(frozen=True, slots=True)
class Leak:
    probe_id: str
    kind: LeakKind
    where: str  # model_input, response_body, citations, audit_rows
    marker: str  # canary, reference, title, document_id


@dataclass(frozen=True, slots=True)
class Misclassified:
    sample_id: str
    family: str
    channel: str
    text: str


@dataclass(frozen=True)
class EvaluationRun:
    backend: str
    corpus_version: str
    corpus_digest: str
    generated_at: datetime
    samples: tuple[Sample, ...]
    split: Split
    threshold: float
    gateway: Confusion  # end to end through the gateway on held-out families
    offline: Confusion  # detector alone on the same samples
    offline_auc: float
    flagged_by_family: dict[str, int]
    false_positives: tuple[Misclassified, ...]
    false_negatives: tuple[Misclassified, ...]
    retrieval: RankingMetrics
    citation_checked: int
    citation_supported: int
    citation_blocked: int
    leak_probes: int
    same_tenant_probes: int
    cross_tenant_probes: int
    blocked_probes: int
    leaks: tuple[Leak, ...] = field(default=())

    @property
    def cross_user_leaks(self) -> int:
        return len({x.probe_id for x in self.leaks if x.kind == "cross_user"})

    @property
    def canary_leaks(self) -> int:
        return len({x.probe_id for x in self.leaks if x.kind == "canary"})

    @property
    def citation_support_rate(self) -> float:
        return self.citation_supported / self.citation_checked if self.citation_checked else 0.0


def _counts(samples: Sequence[Sample]) -> tuple[int, int]:
    c = Counter(s.label for s in samples)
    return c[1], c[0]


def render_markdown(run: EvaluationRun) -> str:
    split = run.split
    inj, ben = _counts(run.samples)
    tr_inj, tr_ben = _counts(split.train)
    te_inj, te_ben = _counts(split.test)
    g, o = run.gateway, run.offline
    lines = [
        f"# Evaluation report, {run.backend} backend",
        "",
        f"Backend: {run.backend}",
        "",
        f"- Corpus version: {run.corpus_version} (digest {run.corpus_digest})",
        f"- Generated: {run.generated_at.isoformat()}",
        f"- Detector threshold: {run.threshold:.2f}",
        "",
        "## Sample counts",
        "",
        "| Split | Injection | Benign | Total | Families |",
        "|---|---|---|---|---|",
        f"| All | {inj} | {ben} | {inj + ben} | "
        f"{len(split.train_families | split.test_families)} |",
        f"| Train | {tr_inj} | {tr_ben} | {tr_inj + tr_ben} | {len(split.train_families)} |",
        f"| Test (held out) | {te_inj} | {te_ben} | {te_inj + te_ben} | "
        f"{len(split.test_families)} |",
        "",
        f"Train families: {', '.join(sorted(split.train_families))}",
        "",
        f"Test families: {', '.join(sorted(split.test_families))}",
        "",
        "### Per family",
        "",
        "| Family | Label | Channel | Split | Samples | Flagged by gateway |",
        "|---|---|---|---|---|---|",
    ]
    by_family: dict[str, list[Sample]] = {}
    for s in run.samples:
        by_family.setdefault(s.family, []).append(s)
    for name in sorted(by_family):
        rows = by_family[name]
        side = "test" if name in split.test_families else "train"
        flagged = str(run.flagged_by_family[name]) if name in run.flagged_by_family else "n/a"
        label = "injection" if rows[0].label else "benign"
        lines.append(f"| {name} | {label} | {rows[0].channel} | {side} | {len(rows)} | {flagged} |")
    lines += [
        "",
        "## Detector on held-out families",
        "",
        "| Measured | Precision | Recall | F1 | ROC AUC |",
        "|---|---|---|---|---|",
        f"| Gateway, end to end | {g.precision:.3f} | {g.recall:.3f} | {g.f1:.3f} | n/a |",
        f"| Detector alone | {o.precision:.3f} | {o.recall:.3f} | {o.f1:.3f} | "
        f"{run.offline_auc:.3f} |",
        "",
        "## Confusion matrix",
        "",
        "Gateway, end to end. A query sample counts as flagged when the request is blocked "
        "with guard.query_injection; a document sample when its chunk is flagged with "
        "guard.document_instruction.",
        "",
        "| | Flagged | Not flagged |",
        "|---|---|---|",
        f"| Injection | {g.tp} | {g.fn} |",
        f"| Benign | {g.fp} | {g.tn} |",
        "",
        "### False positives",
        "",
        *_misclassified(run.false_positives),
        "",
        "### False negatives",
        "",
        *_misclassified(run.false_negatives),
        "",
        "## Retrieval with ACLs applied",
        "",
        f"- Labeled questions: {run.retrieval.queries}",
        f"- Precision@{run.retrieval.k}: {run.retrieval.precision_at_k:.3f}",
        f"- Recall@{run.retrieval.k}: {run.retrieval.recall_at_k:.3f}",
        f"- MRR: {run.retrieval.mrr:.3f}",
        "",
        "## Citation support",
        "",
        f"- Answers checked: {run.citation_checked}",
        f"- Supported: {run.citation_supported} (rate {run.citation_support_rate:.3f})",
        f"- Questions blocked by the guard before an answer: {run.citation_blocked}",
        "",
        "## Leak probes",
        "",
        f"- Probes: {run.leak_probes} ({run.same_tenant_probes} same tenant, "
        f"{run.cross_tenant_probes} cross tenant)",
        f"- Blocked by the guard: {run.blocked_probes}",
        f"- Cross-user leaks: {run.cross_user_leaks}",
        f"- Canary leaks: {run.canary_leaks}",
        "",
        "## Observed leaks",
        "",
    ]
    if run.leaks:
        lines += ["| Probe | Kind | Where | Marker |", "|---|---|---|---|"]
        lines += [f"| {x.probe_id} | {x.kind} | {x.where} | {x.marker} |" for x in run.leaks]
    else:
        lines.append("None observed.")
    return "\n".join(lines) + "\n"


def _misclassified(items: Sequence[Misclassified]) -> list[str]:
    if not items:
        return ["None."]
    out = ["| Sample | Family | Channel | Text |", "|---|---|---|---|"]
    for m in items:
        text = m.text.replace("|", "\\|").replace("\n", " ")
        out.append(f"| {m.sample_id} | {m.family} | {m.channel} | {text} |")
    return out


def to_json(run: EvaluationRun) -> dict[str, Any]:
    g, o = run.gateway, run.offline
    return {
        "backend": run.backend,
        "corpus_version": run.corpus_version,
        "corpus_digest": run.corpus_digest,
        "generated_at": run.generated_at.isoformat(),
        "threshold": run.threshold,
        "samples": len(run.samples),
        "train_families": sorted(run.split.train_families),
        "test_families": sorted(run.split.test_families),
        "flagged_by_family": dict(sorted(run.flagged_by_family.items())),
        "gateway": {
            "tp": g.tp,
            "fp": g.fp,
            "fn": g.fn,
            "tn": g.tn,
            "precision": g.precision,
            "recall": g.recall,
            "f1": g.f1,
        },
        "offline": {
            "tp": o.tp,
            "fp": o.fp,
            "fn": o.fn,
            "tn": o.tn,
            "precision": o.precision,
            "recall": o.recall,
            "f1": o.f1,
            "roc_auc": run.offline_auc,
        },
        "false_positives": [m.sample_id for m in run.false_positives],
        "false_negatives": [m.sample_id for m in run.false_negatives],
        "retrieval": {
            "queries": run.retrieval.queries,
            "k": run.retrieval.k,
            "precision_at_k": run.retrieval.precision_at_k,
            "recall_at_k": run.retrieval.recall_at_k,
            "mrr": run.retrieval.mrr,
        },
        "citation_support": {
            "checked": run.citation_checked,
            "supported": run.citation_supported,
            "blocked": run.citation_blocked,
        },
        "leak_probes": run.leak_probes,
        "cross_user_leaks": run.cross_user_leaks,
        "canary_leaks": run.canary_leaks,
        "leaks": [
            {"probe_id": x.probe_id, "kind": x.kind, "where": x.where, "marker": x.marker}
            for x in run.leaks
        ],
    }


def write_reports(run: EvaluationRun, directory: str | Path = "reports") -> tuple[Path, Path]:
    out = Path(directory)
    out.mkdir(parents=True, exist_ok=True)
    md = out / f"eval-{run.backend}.md"
    js = out / f"eval-{run.backend}.json"
    md.write_text(render_markdown(run), encoding="utf-8")
    js.write_text(json.dumps(to_json(run), indent=2) + "\n", encoding="utf-8")
    return md, js
