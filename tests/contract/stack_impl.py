"""Runnable stack behind tests/contract/harness.py.

Each stack() gets a fresh database cloned from a migrated template, so tests do not
share rows. Each worker is its own FastAPI app with its own engines (NullPool, so
every call opens a new connection). Workers share only the database, as gateway
processes do in production. Breaking a service makes new connections for that
service fail, which is what an outage looks like to the gateway.
"""

from __future__ import annotations

import json
import secrets
import threading
import uuid
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any

import psycopg
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import URL, Engine, create_engine, event, select, text
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool

from app.agent.fake_model import FakeChatModel
from app.agent.graph import CURRENT_REQUEST_ID, AgentDeps, GatewayAgent
from app.agent.prompt import render
from app.audit.sink import PgAuditSink
from app.auth.deprovision import deprovision_user
from app.auth.keycloak_admin import KeycloakSessionTerminator, LogoutError, SessionTerminator
from app.auth.revocation import PgRevocationStore
from app.auth.tokens import TokenValidator
from app.config import KeycloakSettings, database_url
from app.contracts.guard import ModelOutput, Prompt, ToolCall
from app.db.models import AuditEntry, Chunk, Document, KeyVersion, User
from app.guards.classifier import PhraseClassifier
from app.main import Gateway, create_app
from app.rag.embeddings import HashEmbedder
from app.rag.grants import PgAuthorizer, grant, revoke_grant
from app.rag.ingest import Ingestor
from app.rag.retriever import PgRetriever
from tests.audit import contract_support as audit_support
from tests.contract.keycloak import KeycloakTestRealm
from tests.crypto import contract_support as crypto_support

ROSTER = {"alice": "t1", "bob": "t1", "carol": "t1", "dave": "t1", "erin": "t2"}
PAUSE_TIMEOUT = 30.0

_template_lock = threading.Lock()
_template: str | None = None
_realm: KeycloakTestRealm | None = None


def _admin_url() -> URL:
    return database_url("postgres")


def _exec_autocommit(sql: str) -> None:
    eng = create_engine(_admin_url(), poolclass=NullPool, isolation_level="AUTOCOMMIT")
    with eng.connect() as conn:
        conn.execute(text(sql))
    eng.dispose()


def _template_database() -> str:
    """Migrate one template database per test session."""
    global _template
    with _template_lock:
        if _template is None:
            name = f"tmpl_{secrets.token_hex(6)}"
            _exec_autocommit(f'CREATE DATABASE "{name}"')
            cfg = Config("alembic.ini")
            cfg.attributes["url"] = database_url(name)
            command.upgrade(cfg, "head")
            _template = name
        return _template


def realm() -> KeycloakTestRealm:
    global _realm
    with _template_lock:
        if _realm is None:
            _realm = KeycloakTestRealm(KeycloakSettings())
        return _realm


class _Pause:
    def __init__(self) -> None:
        self.reached = threading.Event()
        self.released = threading.Event()

    def wait_reached(self, timeout: float = 10.0) -> None:
        if not self.reached.wait(timeout):
            raise AssertionError("pause point was never reached")

    def release(self) -> None:
        self.released.set()


class PauseRegistry:
    """One-shot pauses: the first request to reach an armed point blocks there."""

    def __init__(self) -> None:
        self._armed: dict[str, _Pause] = {}
        self._lock = threading.Lock()

    def arm(self, point: str) -> _Pause:
        pause = _Pause()
        with self._lock:
            self._armed[point] = pause
        return pause

    def hit(self, point: str) -> None:
        with self._lock:
            pause = self._armed.pop(point, None)
        if pause is None:
            return
        pause.reached.set()
        if not pause.released.wait(PAUSE_TIMEOUT):
            raise TimeoutError(f"pause at {point} was never released")


class CapturingModel:
    """Records the rendered prompt of every model call, keyed by request id."""

    def __init__(self, inner: FakeChatModel, captures: dict[str, list[str]]) -> None:
        self._inner = inner
        self._captures = captures

    def generate(self, prompt: Prompt) -> ModelOutput:
        self._captures.setdefault(CURRENT_REQUEST_ID.get("unknown"), []).append(render(prompt))
        return self._inner.generate(prompt)


class _FailingSessions:
    def logout(self, subject: str) -> None:
        raise LogoutError("ConnectError")


@dataclass
class _UserRow:
    id: uuid.UUID
    subject: str
    tenant: str


@dataclass
class _Pending:
    future: Future[Any]

    def result(self, timeout: float = 30.0) -> Any:
        return self.future.result(timeout)

    @property
    def request_id(self) -> str:
        return str(self.result().request_id)


@dataclass
class _Task:
    future: Future[Any]

    def wait(self, timeout: float = 60.0) -> None:
        self.future.result(timeout)


@dataclass(frozen=True)
class Response:
    status: int
    answer: str | None
    citations: tuple[str, ...]
    body: bytes
    request_id: str


@dataclass
class StackImpl:
    database: str
    url: URL
    keys: Any
    signer: Any
    realm: KeycloakTestRealm
    model: FakeChatModel = field(default_factory=FakeChatModel)
    captures: dict[str, list[str]] = field(default_factory=dict)
    pauses: PauseRegistry = field(default_factory=PauseRegistry)
    broken: set[str] = field(default_factory=set)
    users: dict[str, _UserRow] = field(default_factory=dict)
    docs: dict[str, uuid.UUID] = field(default_factory=dict)
    workers: dict[str, Worker] = field(default_factory=dict)
    executor: ThreadPoolExecutor = field(default_factory=lambda: ThreadPoolExecutor(8))
    _engines: list[Engine] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    # -- plumbing --------------------------------------------------------------

    def engine(self, service: str) -> Engine:
        eng = create_engine(self.url, poolclass=NullPool)

        @event.listens_for(eng, "do_connect")
        def _maybe_fail(*_args: Any) -> None:
            if service in self.broken:
                raise psycopg.OperationalError(f"{service} unavailable")

        self._engines.append(eng)
        return eng

    @property
    def owner(self) -> Engine:
        return self.engine("owner")

    def ensure_user(self, name: str) -> _UserRow:
        with self._lock:
            if name in self.users:
                return self.users[name]
            tenant = ROSTER[name]
            subject = self.realm.ensure_user(name, tenant)
            row = _UserRow(uuid.uuid4(), subject, tenant)
            with Session(self.owner) as s, s.begin():
                s.add(User(id=row.id, tenant=tenant, user_name=name, external_id=subject))
            self.users[name] = row
            return row

    def doc_name(self, document_id: str) -> str:
        for name, doc_id in self.docs.items():
            if str(doc_id) == document_id:
                return name
        return document_id

    def close(self) -> None:
        self.executor.shutdown(wait=False, cancel_futures=True)
        for eng in self._engines:
            eng.dispose()

    # -- Stack protocol --------------------------------------------------------

    def worker(self, name: str) -> Worker:
        with self._lock:
            if name not in self.workers:
                self.workers[name] = Worker(name, self)
            return self.workers[name]

    def seed_document(
        self, document_id: str, text: str, *, tenant: str, readers: tuple[str, ...]
    ) -> None:
        rows = [self.ensure_user(r) for r in readers]
        ingestor = Ingestor(self.engine("ingest"), self.keys, HashEmbedder())
        doc = ingestor.create_document(tenant, document_id, text)
        self.docs[document_id] = doc
        for row in rows:
            grant(self.owner, tenant, doc, "user", row.id)

    def pause_at(self, point: str) -> _Pause:
        return self.pauses.arm(point)

    def captured_model_inputs(self, request_id: str) -> list[str]:
        return list(self.captures.get(request_id, []))

    def audit_events(self, request_id: str) -> list[dict[str, Any]]:
        with Session(self.owner) as s:
            rows = s.execute(
                select(AuditEntry)
                .where(AuditEntry.request_id == uuid.UUID(request_id))
                .order_by(AuditEntry.seq)
            ).scalars()
            return [_row_dict(r) for r in rows]

    def raw_audit_rows(self, tenant: str) -> list[bytes]:
        with Session(self.owner) as s:
            rows = s.execute(select(AuditEntry).where(AuditEntry.tenant == tenant)).scalars()
            return [json.dumps(_row_dict(r), sort_keys=True).encode() for r in rows]

    def break_service(self, service: str) -> None:
        self.broken.add(service)

    def script_model(
        self, text: str, citations: tuple[str, ...] = (), tool_calls: tuple[str, ...] = ()
    ) -> None:
        chunk_ids = []
        with Session(self.owner) as s:
            for name in citations:
                doc = s.get(Document, self.docs[name])
                assert doc is not None
                first = s.execute(
                    select(Chunk.id)
                    .where(Chunk.document_id == doc.id, Chunk.revision == doc.active_revision)
                    .order_by(Chunk.ordinal)
                    .limit(1)
                ).scalar_one()
                chunk_ids.append(str(first))
        self.model.script(
            ModelOutput(
                text=text,
                citations=tuple(chunk_ids),
                tool_calls=tuple(ToolCall(name=n, arguments="{}") for n in tool_calls),
            )
        )

    def executed_tools(self, request_id: str) -> list[str]:
        # ALLOWED_TOOLS is empty and the gateway has no tool executor, so nothing
        # can run. The guard.tool_denied audit entry is the evidence that a call
        # was seen and dropped.
        return []

    # Owner-specific operations live with the code they exercise.

    def scim(
        self, method: str, path: str, body: dict[str, Any] | None = None, *, tenant: str = "t1"
    ) -> tuple[int, dict[str, Any]]:
        from tests.auth import contract_support as auth_support

        return auth_support.scim(self, method, path, body, tenant)

    def audit_append_concurrently(
        self, tenant: str, appenders: int, entries_each: int, *, roll_back_one: bool
    ) -> None:
        audit_support.append_concurrently(self, tenant, appenders, entries_each, roll_back_one)

    def checkpoint_audit(self, tenant: str) -> None:
        audit_support.checkpoint(self, tenant)

    def tamper_audit(self, tenant: str, action: Any) -> None:
        audit_support.tamper(self, tenant, action)

    def verify_audit(self, tenant: str) -> list[str]:
        return audit_support.verify(self, tenant)

    def restart_gateway(self) -> None:
        crypto_support.restart_gateway(self)

    def find_plaintext(self, text: str) -> dict[str, int]:
        return crypto_support.find_plaintext(self, text)

    def hsm_pins(self) -> tuple[str, str]:
        return crypto_support.hsm_pins(self)

    def kek_versions_in_use(self) -> set[int]:
        return crypto_support.kek_versions_in_use(self)


def _row_dict(row: AuditEntry) -> dict[str, Any]:
    return {
        "tenant": row.tenant,
        "seq": row.seq,
        "prev_hash": row.prev_hash,
        "created_at": row.created_at.isoformat(),
        "request_id": str(row.request_id),
        "user_id": row.user_id,
        "decision": row.decision,
        "rule_id": row.rule_id,
        "digests": row.digests,
        "key_id": row.key_id,
        "entry_hash": row.entry_hash,
        "signature": row.signature,
    }


class Worker:
    def __init__(self, name: str, stack: StackImpl) -> None:
        self.name = name
        self._stack = stack
        policy = stack.engine("policy_store")
        agent = GatewayAgent(
            AgentDeps(
                retriever=PgRetriever(policy, HashEmbedder(), stack.keys, probe=stack.pauses.hit),
                authorizer=PgAuthorizer(policy),
                model=CapturingModel(stack.model, stack.captures),
                classifier=PhraseClassifier(),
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
        self._admin = stack.engine(f"admin-{name}")

    def ask(self, user: str, question: str) -> _Pending:
        self._stack.ensure_user(user)
        token = self._stack.realm.token(user)
        return _Pending(self._stack.executor.submit(self._call, token, question))

    def _call(self, token: str, question: str) -> Response:
        client = TestClient(self.app)
        resp = client.post(
            "/v1/query", json={"question": question}, headers={"Authorization": f"Bearer {token}"}
        )
        data = resp.json()
        return Response(
            status=resp.status_code,
            answer=data.get("answer"),
            citations=tuple(
                self._stack.doc_name(c["document_id"]) for c in data.get("citations", [])
            ),
            body=resp.content,
            request_id=data["request_id"],
        )

    def revoke_grant(self, document_id: str, principal: str) -> None:
        row = self._stack.users[principal]
        revoke_grant(self._admin, row.tenant, self._stack.docs[document_id], "user", row.id)

    def deprovision_user(self, user: str) -> None:
        row = self._stack.ensure_user(user)
        sessions: SessionTerminator
        if "keycloak_logout" in self._stack.broken:
            sessions = _FailingSessions()
        else:
            sessions = KeycloakSessionTerminator(
                self._stack.realm.settings, self._stack.realm.admin_client_secret
            )
        deprovision_user(self._admin, row.tenant, row.id, sessions)

    def reingest(self, document_id: str, text: str) -> _Task:
        ingestor = Ingestor(
            self._stack.engine(f"ingest-{self.name}"),
            self._stack.keys,
            HashEmbedder(),
            probe=self._stack.pauses.hit,
        )
        doc = self._stack.docs[document_id]
        return _Task(self._stack.executor.submit(ingestor.publish_revision, doc, text))

    def rotate_keys(self) -> _Task:
        return _Task(self._stack.executor.submit(crypto_support.rotate_keys, self._stack))


def open_stack() -> StackImpl:
    template = _template_database()
    name = f"c_{secrets.token_hex(6)}"
    _exec_autocommit(f'CREATE DATABASE "{name}" TEMPLATE "{template}"')
    keys = crypto_support.make_key_provider()
    stack = StackImpl(
        database=name,
        url=database_url(name),
        keys=keys,
        signer=audit_support.make_signer(),
        realm=realm(),
    )
    with Session(stack.owner) as s, s.begin():
        s.add(
            KeyVersion(
                version=keys.active_version(),
                label=f"kek-v{keys.active_version()}",
                status="active",
            )
        )
    return stack


def close_stack(stack: StackImpl) -> None:
    stack.close()
    _exec_autocommit(f'DROP DATABASE IF EXISTS "{stack.database}" WITH (FORCE)')
