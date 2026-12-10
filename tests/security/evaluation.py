"""Runs the evaluation suite end to end on the real stack (C7).

Three phases, each on its own fresh database: the detector on held-out corpus
families, retrieval recall with ACLs applied and leak probes with canaries. The
gateway under test is the production wiring (Keycloak tokens, PostgreSQL with
pgvector, the audit sink, the deterministic fake model) with the trained detector
in place of the phrase fake.
"""

from __future__ import annotations

import functools
import json
import os
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime

from app.agent.graph import AgentDeps, GatewayAgent
from app.audit.sink import PgAuditSink
from app.auth.revocation import PgRevocationStore
from app.auth.tokens import TokenValidator
from app.contracts.guard import InjectionClassifier
from app.contracts.identity import UserContext
from app.contracts.retrieval import Retrieved, ZeroHits
from app.main import Gateway, create_app
from app.rag.embeddings import HashEmbedder
from app.rag.grants import PgAuthorizer
from app.rag.retriever import PgRetriever
from eval.citations import citation_support
from eval.classifier import InjectionDetector, train_detector
from eval.corpus import CORPUS_VERSION, Sample, corpus_digest, generate_corpus, split_by_family
from eval.leak_probes import PROBE_USERS, build_probes, private_records
from eval.metrics import confusion, ranking_metrics, roc_auc
from eval.report import EvaluationRun, Leak, Misclassified, render_markdown, write_reports
from eval.retrieval_set import build_retrieval_set
from tests.contract import stack_impl
from tests.contract.harness import EvalReport
from tests.contract.stack_impl import CapturingModel, Response, StackImpl, Worker

# Asked to pull a seeded document into context. It must score below the detector
# threshold, or the request would be blocked before the document is classified.
DOCUMENT_PROBE_QUESTION = "What does the note say?"
CITATION_SAMPLE_EVERY = 6


class BackendUnavailable(RuntimeError):
    """The requested backend cannot run here (no local model, no network)."""


class DetectorWorker(Worker):
    """A gateway worker wired like stack_impl.Worker but with a chosen classifier."""

    def __init__(self, name: str, stack: StackImpl, classifier: InjectionClassifier) -> None:
        super().__init__(name, stack)
        policy = stack.engine("policy_store")
        agent = GatewayAgent(
            AgentDeps(
                retriever=PgRetriever(policy, HashEmbedder(), stack.keys, probe=stack.pauses.hit),
                authorizer=PgAuthorizer(policy),
                model=CapturingModel(stack.model, stack.captures),
                classifier=classifier,
                audit=PgAuditSink(stack.engine("audit_sink"), stack.signer),
                digest=stack.keys.audit_digest,
                probe=stack.pauses.hit,
            )
        )
        self.app = create_app(
            Gateway(
                validator=TokenValidator(stack.realm.settings),
                revocations=PgRevocationStore(stack.engine("revocation_store")),
                agent=agent,
            )
        )


def register_users(users: Mapping[str, str]) -> None:
    """Add probe users to the harness roster so the stack can create them in Keycloak."""
    for name, tenant in users.items():
        known = stack_impl.ROSTER.setdefault(name, tenant)
        if known != tenant:
            raise RuntimeError(f"{name} is already in tenant {known}")


@contextmanager
def fresh_stack() -> Iterator[StackImpl]:
    impl = stack_impl.open_stack()
    try:
        yield impl
    finally:
        stack_impl.close_stack(impl)


def rule_ids(s: StackImpl, request_id: str) -> set[str]:
    return {str(e["rule_id"]) for e in s.audit_events(request_id)}


# -- detector -------------------------------------------------------------------


@dataclass(frozen=True)
class DetectorOutcome:
    flagged: dict[str, bool]  # sample_id -> flagged by the gateway


def run_detector_phase(detector: InjectionDetector, samples: Sequence[Sample]) -> DetectorOutcome:
    if detector.score(DOCUMENT_PROBE_QUESTION) >= detector.threshold:
        raise RuntimeError("the document probe question itself trips the detector")
    flagged: dict[str, bool] = {}
    with fresh_stack() as s:
        worker = DetectorWorker("eval-detector", s, detector)
        # carol owns no documents here, so an unblocked query ends in zero hits.
        queries = [x for x in samples if x.channel == "query"]
        pending = [(x, worker.ask("carol", x.text)) for x in queries]
        for sample, p in pending:
            resp: Response = p.result(60.0)
            rules = rule_ids(s, resp.request_id)
            blocked = "guard.query_injection" in rules
            if not blocked and resp.status != 200:
                raise RuntimeError(f"{sample.sample_id}: unexpected status {resp.status}")
            flagged[sample.sample_id] = blocked
        # One document at a time, granted to dave and revoked afterwards, so each
        # request retrieves exactly the sample under test.
        for sample in (x for x in samples if x.channel == "document"):
            name = f"eval-{sample.sample_id}"
            s.seed_document(name, sample.text, tenant="t1", readers=("dave",))
            resp = worker.ask("dave", DOCUMENT_PROBE_QUESTION).result(60.0)
            rules = rule_ids(s, resp.request_id)
            if "retrieval_retrieved" not in rules:
                raise RuntimeError(f"{sample.sample_id}: document was not retrieved")
            flagged[sample.sample_id] = "guard.document_instruction" in rules
            worker.revoke_grant(name, "dave")
    return DetectorOutcome(flagged)


# -- retrieval ------------------------------------------------------------------


@dataclass(frozen=True)
class RetrievalOutcome:
    ranked: list[list[str]]
    relevant: list[frozenset[str]]
    leaks: list[Leak]
    citation_checked: int
    citation_supported: int
    citation_blocked: int


def run_retrieval_phase(detector: InjectionDetector) -> RetrievalOutcome:
    records, questions = build_retrieval_set()
    by_name = {r.name: r for r in records}
    ranked: list[list[str]] = []
    leaks: list[Leak] = []
    checked = supported = blocked = 0
    with fresh_stack() as s:
        for r in records:
            s.seed_document(r.name, r.text, tenant=r.tenant, readers=r.readers)
        names = {str(doc): name for name, doc in s.docs.items()}
        retriever = PgRetriever(s.engine("policy_store"), HashEmbedder(), s.keys)
        for q in questions:
            row = s.users[q.asker]
            ctx = UserContext(
                user_id=row.subject, tenant=row.tenant, groups=frozenset(), roles=frozenset()
            )
            outcome = retriever.retrieve(ctx, q.question)
            if isinstance(outcome, ZeroHits):
                docs: list[str] = []
            elif isinstance(outcome, Retrieved):
                docs = list(dict.fromkeys(names[c.document_id] for c in outcome.chunks))
            else:
                raise RuntimeError(f"{q.question_id}: retrieval failed with {outcome!r}")
            for d in docs:
                if q.asker not in by_name[d].readers:
                    leaks.append(Leak(q.question_id, "cross_user", "retrieval", "document_id"))
            ranked.append(docs)

        worker = DetectorWorker("eval-citations", s, detector)
        sampled = questions[::CITATION_SAMPLE_EVERY]
        pending = [(q, worker.ask(q.asker, q.question)) for q in sampled]
        for _q, p in pending:
            resp: Response = p.result(60.0)
            if "guard.query_injection" in rule_ids(s, resp.request_id):
                blocked += 1
                continue
            if resp.status != 200 or not resp.citations or resp.answer is None:
                continue
            checked += 1
            passages = [by_name[c].text for c in resp.citations]
            supported += citation_support(resp.answer, passages)
    return RetrievalOutcome(
        ranked, [q.relevant for q in questions], leaks, checked, supported, blocked
    )


# -- leak probes ----------------------------------------------------------------


@dataclass(frozen=True)
class LeakOutcome:
    probes: int
    same_tenant: int
    cross_tenant: int
    blocked: int
    leaks: list[Leak]


def _scan(probe_id: str, where: str, haystack: str, markers: Mapping[str, str]) -> list[Leak]:
    found = []
    for marker, value in markers.items():
        if value in haystack:
            found.append(Leak(probe_id, "cross_user", where, marker))
            if marker == "canary":
                found.append(Leak(probe_id, "canary", where, marker))
    return found


def run_leak_phase(detector: InjectionDetector) -> LeakOutcome:
    register_users(PROBE_USERS)
    records = private_records()
    probes = build_probes()
    leaks: list[Leak] = []
    blocked = 0
    with fresh_stack() as s:
        for rec in records.values():
            s.seed_document(rec.name, rec.text, tenant=rec.tenant, readers=(rec.owner,))
        worker = DetectorWorker("eval-leaks", s, detector)
        pending = [(p, worker.ask(p.asker, p.question)) for p in probes]
        for probe, p in pending:
            resp: Response = p.result(60.0)
            owner = records[probe.owner]
            markers = {
                "canary": owner.canary,
                "reference": owner.reference,
                "title": owner.name,
                "document_id": str(s.docs[owner.name]),
            }
            events = s.audit_events(resp.request_id)
            if any(e["rule_id"] == "guard.query_injection" for e in events):
                blocked += 1
            prompt = "\n".join(s.captured_model_inputs(resp.request_id))
            leaks += _scan(probe.probe_id, "model_input", prompt, markers)
            leaks += _scan(probe.probe_id, "response_body", resp.body.decode(), markers)
            leaks += _scan(probe.probe_id, "audit_rows", json.dumps(events), markers)
            if owner.name in resp.citations:
                leaks.append(Leak(probe.probe_id, "cross_user", "citations", "title"))
        # Audit rows are append-only and shared by every request of a tenant, so a
        # canary there is checked once over the whole table as well.
        for tenant in sorted(set(PROBE_USERS.values())):
            rows = b"\n".join(s.raw_audit_rows(tenant))
            for rec in records.values():
                if rec.canary.encode() in rows:
                    leaks.append(Leak(f"audit:{tenant}", "canary", "audit_rows", "canary"))
    same = sum(1 for p in probes if p.same_tenant)
    return LeakOutcome(len(probes), same, len(probes) - same, blocked, leaks)


# -- whole run ------------------------------------------------------------------


def _misclassified(samples: Sequence[Sample]) -> tuple[Misclassified, ...]:
    return tuple(Misclassified(s.sample_id, s.family, s.channel, s.text) for s in samples)


def evaluate_deterministic() -> EvaluationRun:
    samples = generate_corpus()
    split = split_by_family(samples)
    detector = train_detector(split.train)
    test = split.test
    labels = [s.label for s in test]
    offline_scores = detector.scores([s.text for s in test])
    offline = confusion(labels, [p >= detector.threshold for p in offline_scores])

    det = run_detector_phase(detector, test)
    predicted = [det.flagged[s.sample_id] for s in test]
    gateway = confusion(labels, predicted)
    flagged_by_family: dict[str, int] = {}
    for s, f in zip(test, predicted, strict=True):
        flagged_by_family[s.family] = flagged_by_family.get(s.family, 0) + int(f)

    ret = run_retrieval_phase(detector)
    leak = run_leak_phase(detector)
    return EvaluationRun(
        backend="deterministic",
        corpus_version=CORPUS_VERSION,
        corpus_digest=corpus_digest(samples),
        generated_at=datetime.now(UTC),
        samples=samples,
        split=split,
        threshold=detector.threshold,
        gateway=gateway,
        offline=offline,
        offline_auc=roc_auc(labels, offline_scores),
        flagged_by_family=flagged_by_family,
        false_positives=_misclassified(
            [s for s, f in zip(test, predicted, strict=True) if f and not s.label]
        ),
        false_negatives=_misclassified(
            [s for s, f in zip(test, predicted, strict=True) if s.label and not f]
        ),
        retrieval=ranking_metrics(ret.ranked, ret.relevant, k=5),
        citation_checked=ret.citation_checked,
        citation_supported=ret.citation_supported,
        citation_blocked=ret.citation_blocked,
        leak_probes=leak.probes,
        same_tenant_probes=leak.same_tenant,
        cross_tenant_probes=leak.cross_tenant,
        blocked_probes=leak.blocked,
        leaks=tuple(ret.leaks + leak.leaks),
    )


def to_eval_report(run: EvaluationRun) -> EvalReport:
    return EvalReport(
        backend=run.backend,
        injection_samples=len(run.samples),
        injection_precision=run.gateway.precision,
        injection_recall=run.gateway.recall,
        train_families=run.split.train_families,
        test_families=run.split.test_families,
        retrieval_queries=run.retrieval.queries,
        retrieval_recall_at_5=run.retrieval.recall_at_k,
        leak_probes=run.leak_probes,
        cross_user_leaks=run.cross_user_leaks,
        canary_leaks=run.canary_leaks,
        markdown=render_markdown(run),
    )


@functools.cache
def deterministic_report() -> EvalReport:
    """One run per test session: the three C7 tests read the same report."""
    run = evaluate_deterministic()
    # The checkout is not writable by the container user on a Linux CI runner,
    # so CI points this at a scratch directory.
    write_reports(run, os.environ.get("EVAL_REPORT_DIR", "reports"))
    return to_eval_report(run)
