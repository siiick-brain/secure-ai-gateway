"""Seam between the contract tests and the running gateway.

The tests drive a real stack: gateway workers, PostgreSQL with pgvector, Keycloak,
the deterministic fake model and fake embeddings. Each worker is a separate process
or thread with its own database connections, so "another worker" means a second
code path that shares only the database, as in production.

The protocol below is what the tests may use. tests/contract/stack_impl.py
implements it; operations that belong to one component (SCIM, the audit verifier,
key rotation, the evaluation suite) are delegated to that component's
tests/<component>/contract_support.py.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Literal, Protocol

PausePoint = Literal[
    "retrieval_midway",
    "before_dispatch",
    "generation",
    "validate_output",
    "before_release",
    "record_release",
    "reingest_midway",
    "key_rotation_midway",
]
TamperAction = Literal["edit", "delete", "reorder", "delete_checkpointed_tail"]
Service = Literal["revocation_store", "policy_store", "audit_sink", "keycloak_logout"]


@dataclass(frozen=True)
class GatewayResponse:
    status: int
    answer: str | None
    citations: tuple[str, ...]
    body: bytes


@dataclass(frozen=True)
class SelectivityResult:
    eligible_chunks: int
    queries: int
    recall_at_5: float
    p50_ms: float
    p95_ms: float


def run_retrieval_benchmark() -> list[SelectivityResult]:
    """Load the 100k-chunk fixture from docs/contracts/C4 and measure every
    selectivity level. Recall is against exact search over the user's
    authorized rows; latency is measured in a separate pass."""
    from tests.rag.contract_support import run_benchmark

    return run_benchmark()


def citation_support(claim: str, passages: list[str]) -> bool:
    """Offline citation support evaluator from the evaluation suite."""
    from tests.security.contract_support import citation_support as judge

    return judge(claim, passages)


@dataclass(frozen=True)
class EvalReport:
    backend: str
    injection_samples: int
    injection_precision: float
    injection_recall: float
    train_families: frozenset[str]
    test_families: frozenset[str]
    retrieval_queries: int
    retrieval_recall_at_5: float
    leak_probes: int
    cross_user_leaks: int
    canary_leaks: int
    markdown: str


def run_evaluation(backend: Literal["deterministic", "ollama"]) -> EvalReport:
    from tests.security.contract_support import run_evaluation as run

    return run(backend)


class Pause(Protocol):
    def wait_reached(self, timeout: float = 10.0) -> None: ...

    def release(self) -> None: ...


class PendingRequest(Protocol):
    request_id: str

    def result(self, timeout: float = 30.0) -> GatewayResponse: ...


class Task(Protocol):
    def wait(self, timeout: float = 30.0) -> None: ...


class Worker(Protocol):
    name: str

    def ask(self, user: str, question: str) -> PendingRequest: ...

    def revoke_grant(self, document_id: str, principal: str) -> None: ...

    def deprovision_user(self, user: str) -> None: ...

    def rotate_keys(self) -> Task:
        """Start KEK rotation: create the next version and re-wrap every data key."""
        ...

    def reingest(self, document_id: str, text: str) -> Task:
        """Start ingesting a new revision of the document in the background."""
        ...


class Stack(Protocol):
    def worker(self, name: str) -> Worker: ...

    def seed_document(
        self, document_id: str, text: str, *, tenant: str, readers: tuple[str, ...]
    ) -> None: ...

    def pause_at(self, point: PausePoint) -> Pause: ...

    def captured_model_inputs(self, request_id: str) -> list[str]: ...

    def audit_events(self, request_id: str) -> list[dict[str, Any]]: ...

    def break_service(self, service: Service) -> None: ...

    def audit_append_concurrently(
        self, tenant: str, appenders: int, entries_each: int, *, roll_back_one: bool
    ) -> None:
        """Run appenders in parallel transactions. With roll_back_one, one
        transaction rolls back after taking the chain head and the others resume."""
        ...

    def checkpoint_audit(self, tenant: str) -> None: ...

    def tamper_audit(self, tenant: str, action: TamperAction) -> None:
        """Modify the audit table directly with owner rights, bypassing the sink."""
        ...

    def verify_audit(self, tenant: str) -> list[str]:
        """Run the verification CLI. Returns its findings, empty when intact."""
        ...

    def raw_audit_rows(self, tenant: str) -> list[bytes]: ...

    def script_model(
        self, text: str, citations: tuple[str, ...] = (), tool_calls: tuple[str, ...] = ()
    ) -> None:
        """Make the fake model return this output on its next call. Citations are
        document ids and resolve to that document's first chunk id."""
        ...

    def executed_tools(self, request_id: str) -> list[str]: ...

    def restart_gateway(self) -> None:
        """Kill every gateway worker and background job without a clean shutdown,
        then start them again."""
        ...

    def find_plaintext(self, text: str) -> dict[str, int]:
        """Count occurrences of text in each store: every database table, gateway
        and service logs, the audit checkpoint file, temp directories, the SoftHSM
        token directory and the model input capture."""
        ...

    def hsm_pins(self) -> tuple[str, str]:
        """The SO and user PINs the stack was started with, read from the secret files."""
        ...

    def kek_versions_in_use(self) -> set[int]: ...

    def scim(
        self, method: str, path: str, body: dict[str, Any] | None = None, *, tenant: str = "t1"
    ) -> tuple[int, dict[str, Any]]:
        """Call the SCIM API with the provisioning credential of the given tenant."""
        ...


@contextmanager
def stack() -> Iterator[Stack]:
    from tests.contract.stack_impl import close_stack, open_stack

    impl = open_stack()
    try:
        yield impl  # type: ignore[misc]
    finally:
        close_stack(impl)
