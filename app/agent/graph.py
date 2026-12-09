"""Request flow as a LangGraph state machine.

Nodes run in a fixed order: classify, retrieve, authorize_before_dispatch,
generate, validate_output, authorize_before_release, record_release, release. Any
node can end the request through withhold, which records the cause and returns a
refusal. Nothing is streamed: the answer leaves only after release (rule 7).
"""

from __future__ import annotations

import contextvars
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal, TypedDict

from langgraph.graph import END, START, StateGraph

from app.agent.prompt import SYSTEM_PROMPT, render
from app.contracts.audit import AuditEvent, AuditSink, AuditSinkError, Decision
from app.contracts.guard import ALLOWED_TOOLS, ChatModel, InjectionClassifier, ModelOutput, Prompt
from app.contracts.identity import Authorizer, DecisionPoint, Recheck, UserContext
from app.contracts.retrieval import Chunk, Denied, PolicyFailure, Retrieved, Retriever, ZeroHits
from app.probes import Probe, no_probe

NO_ANSWER = "The records you can access do not answer this question."

# The request id of the request whose model call is running in this thread. The
# integration suite uses it to attribute captured model input to a request.
CURRENT_REQUEST_ID: contextvars.ContextVar[str] = contextvars.ContextVar("current_request_id")

ErrorCode = Literal["invalid_request", "not_available", "unavailable"]


@dataclass(frozen=True, slots=True)
class AgentDeps:
    retriever: Retriever
    authorizer: Authorizer
    model: ChatModel
    classifier: InjectionClassifier
    audit: AuditSink
    digest: Callable[[str, bytes], str]  # (tenant, data) -> hex HMAC
    probe: Probe = no_probe


@dataclass(frozen=True, slots=True)
class AgentResult:
    status: int
    answer: str | None
    citations: tuple[Chunk, ...]
    error: ErrorCode | None


class State(TypedDict, total=False):
    request_id: str
    user: UserContext
    question: str
    chunks: tuple[Chunk, ...]
    output: ModelOutput
    answer: str
    citations: tuple[Chunk, ...]
    zero_hits: bool
    refusal: tuple[int, ErrorCode, str]  # status, client error code, audit rule id
    result: AgentResult


class GatewayAgent:
    def __init__(self, deps: AgentDeps) -> None:
        self._d = deps
        self._graph = self._build()

    def run(self, request_id: str, user: UserContext, question: str) -> AgentResult:
        final = self._graph.invoke({"request_id": request_id, "user": user, "question": question})
        result: AgentResult = final["result"]
        return result

    # -- helpers ---------------------------------------------------------------

    def _hmac(self, state: State, data: bytes) -> str:
        return self._d.digest(state["user"].tenant, data)

    def _chunk_digests(self, state: State, chunks: tuple[Chunk, ...]) -> dict[str, object]:
        ids = "\n".join(sorted(c.chunk_id for c in chunks)).encode()
        docs = sorted({c.document_id for c in chunks})
        return {
            "chunk_set_hmac": self._hmac(state, ids),
            "document_refs_hmac": [self._hmac(state, d.encode()) for d in docs],
        }

    def _audit(self, state: State, decision: Decision, rule_id: str, **digests: object) -> None:
        digests.setdefault("query_hmac", self._hmac(state, state["question"].encode()))
        self._d.audit.append(
            AuditEvent(
                tenant=state["user"].tenant,
                request_id=state["request_id"],
                user_id=state["user"].user_id,
                decision=decision,
                rule_id=rule_id,
                created_at=datetime.now(UTC),
                digests=digests,  # type: ignore[arg-type]
            )
        )

    @staticmethod
    def _refuse(status: int, error: ErrorCode, rule_id: str) -> State:
        return {"refusal": (status, error, rule_id)}

    def _audited(self, state: State, decision: Decision, rule_id: str, **digests: object) -> State:
        """Write an audit entry; if the sink fails, the request ends with 503."""
        try:
            self._audit(state, decision, rule_id, **digests)
        except AuditSinkError:
            return self._refuse(503, "unavailable", "audit.sink_failure")
        return {}

    # -- nodes -----------------------------------------------------------------

    def classify(self, state: State) -> State:
        if self._d.classifier.score(state["question"]) >= self._d.classifier.threshold:
            return self._audited(state, Decision.GUARD, "guard.query_injection") or self._refuse(
                400, "invalid_request", "guard.query_injection"
            )
        return {}

    def retrieve(self, state: State) -> State:
        outcome = self._d.retriever.retrieve(state["user"], state["question"])
        match outcome:
            case Retrieved(chunks=chunks):
                failed = self._audited(
                    state,
                    Decision.RETRIEVAL,
                    "retrieval_retrieved",
                    **self._chunk_digests(state, chunks),
                )
                if failed:
                    return failed
                for chunk in chunks:
                    if self._d.classifier.score(chunk.text) >= self._d.classifier.threshold:
                        # Flag and keep as delimited data: the reader may be entitled
                        # to the record even though it contains instruction-like text.
                        failed = self._audited(
                            state,
                            Decision.GUARD,
                            "guard.document_instruction",
                            chunk_set_hmac=self._hmac(state, chunk.chunk_id.encode()),
                        )
                        if failed:
                            return failed
                return {"chunks": chunks}
            case ZeroHits():
                return self._audited(state, Decision.RETRIEVAL, "retrieval_zero_hits") or {
                    "zero_hits": True,
                    "answer": NO_ANSWER,
                    "citations": (),
                }
            case Denied(cause=cause):
                rule = f"retrieval_denied.{cause}"
            case PolicyFailure(cause=cause):
                rule = f"retrieval_policy_failure.{cause}"
        return self._audited(state, Decision.RETRIEVAL, rule) or self._refuse(
            403, "not_available", rule
        )

    def _recheck(self, state: State, point: DecisionPoint, decision: Decision) -> State:
        self._d.probe(str(point))
        docs = frozenset(c.document_id for c in state["chunks"])
        verdict = self._d.authorizer.recheck(state["user"], docs, point)
        rule = f"authz_{point}.{verdict}"
        failed = self._audited(state, decision, rule)
        if failed:
            return failed
        if verdict is not Recheck.ALLOW:
            return self._refuse(403, "not_available", rule)
        return {}

    def authorize_before_dispatch(self, state: State) -> State:
        return self._recheck(state, DecisionPoint.BEFORE_DISPATCH, Decision.AUTHZ_BEFORE_DISPATCH)

    def generate(self, state: State) -> State:
        prompt = Prompt(system=SYSTEM_PROMPT, question=state["question"], context=state["chunks"])
        token = CURRENT_REQUEST_ID.set(state["request_id"])
        try:
            output = self._d.model.generate(prompt)
        except Exception:  # noqa: BLE001  # any model failure ends the request closed
            return self._refuse(503, "unavailable", "generate.model_error")
        finally:
            CURRENT_REQUEST_ID.reset(token)
        self._d.probe("generation")
        return {"output": output}

    def validate_output(self, state: State) -> State:
        self._d.probe("validate_output")
        output = state["output"]
        for call in output.tool_calls:
            if call.name not in ALLOWED_TOOLS:
                failed = self._audited(state, Decision.GUARD, "guard.tool_denied")
                if failed:
                    return failed
        supplied = {c.chunk_id: c for c in state["chunks"]}
        if any(cid not in supplied for cid in output.citations):
            rule = "output_validation.unknown_citation"
            return self._audited(state, Decision.OUTPUT_VALIDATION, rule) or self._refuse(
                403, "not_available", rule
            )
        cited = tuple(supplied[cid] for cid in dict.fromkeys(output.citations))
        if not cited:
            answer, rule = NO_ANSWER, "output_validation.uncited"
        else:
            answer, rule = output.text, "output_validation.passed"
        failed = self._audited(
            state,
            Decision.OUTPUT_VALIDATION,
            rule,
            answer_hmac=self._hmac(state, answer.encode()),
            prompt_hmac=self._hmac(
                state,
                render(Prompt(SYSTEM_PROMPT, state["question"], state["chunks"])).encode(),
            ),
        )
        return failed or {"answer": answer, "citations": cited}

    def authorize_before_release(self, state: State) -> State:
        return self._recheck(state, DecisionPoint.BEFORE_RELEASE, Decision.AUTHZ_BEFORE_RELEASE)

    def record_release(self, state: State) -> State:
        self._d.probe("record_release")
        return self._audited(
            state,
            Decision.RELEASE_ALLOWED,
            "release.zero_hits" if state.get("zero_hits") else "release.allowed",
            answer_hmac=self._hmac(state, state["answer"].encode()),
            **self._chunk_digests(state, state["citations"]) if state["citations"] else {},
        )

    def release(self, state: State) -> State:
        return {
            "result": AgentResult(200, state["answer"], state["citations"], None),
        }

    def withhold(self, state: State) -> State:
        status, error, rule = state["refusal"]
        try:
            self._audit(state, Decision.RELEASE_WITHHELD, rule)
        except AuditSinkError:
            pass  # already refusing; a sink outage cannot make this less closed
        return {"result": AgentResult(status, None, (), error)}

    # -- wiring ----------------------------------------------------------------

    def _build(self) -> Any:
        g = StateGraph(State)
        order = [
            "classify",
            "retrieve",
            "authorize_before_dispatch",
            "generate",
            "validate_output",
            "authorize_before_release",
            "record_release",
        ]
        for name in order:
            g.add_node(name, getattr(self, name))
        g.add_node("release", self.release)
        g.add_node("withhold", self.withhold)
        g.add_edge(START, "classify")

        def route(nxt: str) -> Callable[[State], str]:
            def choose(state: State) -> str:
                if "refusal" in state:
                    return "withhold"
                if nxt == "authorize_before_dispatch" and state.get("zero_hits"):
                    return "record_release"
                return nxt

            return choose

        for current, nxt in zip(order, [*order[1:], "release"], strict=True):
            g.add_conditional_edges(current, route(nxt))
        g.add_edge("release", END)
        g.add_edge("withhold", END)
        return g.compile()
