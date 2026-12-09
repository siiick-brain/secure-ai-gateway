"""In-memory stand-ins for the agent's dependencies. Synthetic data only."""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass, field

from app.agent.fake_model import FakeChatModel
from app.agent.graph import AgentDeps, GatewayAgent
from app.contracts.audit import AuditEvent, AuditReceipt, AuditSinkError
from app.contracts.guard import ChatModel, InjectionClassifier, ModelOutput, Prompt
from app.contracts.identity import DecisionPoint, Recheck, UserContext
from app.contracts.retrieval import Chunk, RetrievalOutcome, Retrieved
from app.guards.classifier import PhraseClassifier

ALICE = UserContext(user_id="u-alice", tenant="t1", groups=frozenset(), roles=frozenset())


def chunk(n: int, text: str) -> Chunk:
    return Chunk(chunk_id=f"c{n}", document_id=f"d{n}", revision=1, classification="phi", text=text)


CHUNKS = (chunk(1, "HbA1c on 3 March was 8.1%."), chunk(2, "Metformin was started on 4 March."))


@dataclass
class FakeRetriever:
    outcome: RetrievalOutcome = field(default_factory=lambda: Retrieved(CHUNKS))
    calls: int = 0

    def retrieve(self, user: UserContext, query: str) -> RetrievalOutcome:
        self.calls += 1
        return self.outcome


@dataclass
class FakeAuthorizer:
    verdicts: dict[DecisionPoint, Recheck] = field(default_factory=dict)

    def recheck(
        self, user: UserContext, document_ids: frozenset[str], point: DecisionPoint
    ) -> Recheck:
        return self.verdicts.get(point, Recheck.ALLOW)


@dataclass
class RecordingSink:
    """Fails every append whose rule id starts with one of fail_rules."""

    fail_rules: tuple[str, ...] = ()
    events: list[AuditEvent] = field(default_factory=list)

    def append(self, event: AuditEvent) -> AuditReceipt:
        if self.fail_rules and event.rule_id.startswith(self.fail_rules):
            raise AuditSinkError("sink down")
        self.events.append(event)
        return AuditReceipt(event.tenant, len(self.events), "0" * 64)

    @property
    def rules(self) -> list[str]:
        return [e.rule_id for e in self.events]


class RecordingModel:
    def __init__(self, inner: ChatModel | None = None) -> None:
        self.inner = inner or FakeChatModel()
        self.prompts: list[Prompt] = []

    def generate(self, prompt: Prompt) -> ModelOutput:
        self.prompts.append(prompt)
        return self.inner.generate(prompt)


class FailingModel:
    def generate(self, prompt: Prompt) -> ModelOutput:
        raise RuntimeError("model down")


@dataclass
class FixedClassifier:
    value: float
    threshold: float = 0.5

    def score(self, text: str) -> float:
        return self.value


def digest(tenant: str, data: bytes) -> str:
    return hashlib.sha256(tenant.encode() + b"\x00" + data).hexdigest()


@dataclass
class Rig:
    agent: GatewayAgent
    retriever: FakeRetriever
    authorizer: FakeAuthorizer
    model: RecordingModel
    sink: RecordingSink
    probes: list[str]


def rig(
    *,
    retriever: FakeRetriever | None = None,
    authorizer: FakeAuthorizer | None = None,
    model: ChatModel | None = None,
    classifier: InjectionClassifier | None = None,
    sink: RecordingSink | None = None,
    script: ModelOutput | None = None,
    probe: Callable[[str], None] | None = None,
) -> Rig:
    inner = FakeChatModel()
    if script is not None:
        inner.script(script)
    recording = RecordingModel(model or inner)
    probes: list[str] = []

    def record(point: str) -> None:
        probes.append(point)
        if probe is not None:
            probe(point)

    retriever = retriever or FakeRetriever()
    authorizer = authorizer or FakeAuthorizer()
    sink = sink or RecordingSink()
    agent = GatewayAgent(
        AgentDeps(
            retriever=retriever,
            authorizer=authorizer,
            model=recording,
            classifier=classifier or PhraseClassifier(),
            audit=sink,
            digest=digest,
            probe=record,
        )
    )
    return Rig(agent, retriever, authorizer, recording, sink, probes)
