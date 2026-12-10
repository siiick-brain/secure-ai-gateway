"""FastAPI application and wiring.

No postponed annotations here: FastAPI reads the route signatures at definition
time, and the user dependency is a local of create_app.
"""

import importlib
import os
import threading
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Annotated, Any

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy import Engine, create_engine
from starlette.concurrency import run_in_threadpool

from app import production
from app.agent.fake_model import FakeChatModel
from app.agent.graph import AgentDeps, GatewayAgent
from app.audit.signing import Signer
from app.audit.sink import PgAuditSink
from app.auth.dependencies import TokenValidatorLike, user_dependency
from app.auth.logout_worker import run_forever as run_logout_worker
from app.auth.revocation import PgRevocationStore
from app.auth.scim import scim_router
from app.auth.tokens import TokenValidator
from app.config import KeycloakSettings, RateLimitSettings, database_url
from app.contracts.guard import ChatModel, InjectionClassifier
from app.contracts.identity import RevocationStore, UserContext
from app.contracts.keys import KeyProvider
from app.db.ratelimit import PgRateLimiter, RateLimiter, RateLimiterUnavailable
from app.guards.classifier import PhraseClassifier
from app.production import ProductionConfigError
from app.rag.embeddings import HashEmbedder
from app.rag.grants import PgAuthorizer
from app.rag.retriever import PgRetriever
from app.schemas.api import Citation, ErrorResponse, QueryRequest, QueryResponse

_ERRORS = {
    400: "invalid_request",
    401: "unauthorized",
    403: "not_available",
    429: "rate_limited",
    503: "unavailable",
}
# Liveness only. It touches no dependency, so an orchestrator does not restart
# healthy workers during a database outage that the request path already fails
# closed on.
HEALTH_PATH = "/healthz"


@dataclass(frozen=True, slots=True)
class Gateway:
    validator: TokenValidatorLike
    revocations: RevocationStore
    agent: GatewayAgent
    # None turns limiting off. Only test stacks that predate the limiter build a
    # Gateway without one; build_gateway always sets it.
    limiter: RateLimiter | None = None
    limits: RateLimitSettings = field(default_factory=RateLimitSettings)


def _error(request: Request, status: int, headers: Mapping[str, str] | None = None) -> JSONResponse:
    body = ErrorResponse(
        error=_ERRORS.get(status, "unavailable"),  # type: ignore[arg-type]
        request_id=request.state.request_id,
    )
    return JSONResponse(status_code=status, content=body.model_dump(), headers=headers)


def _client_address(request: Request) -> str:
    # The socket peer, not X-Forwarded-For: a client can write any value into that
    # header and pick a fresh bucket per request. Behind a reverse proxy, uvicorn's
    # --forwarded-allow-ips decides which proxies may rewrite the peer.
    return request.client.host if request.client is not None else "unknown"


def _check_limit(limiter: RateLimiter, scope: str, key: str, limit: int) -> None:
    try:
        decision = limiter.hit(scope, key, limit)
    except RateLimiterUnavailable as exc:
        raise HTTPException(status_code=503) from exc
    if not decision.allowed:
        raise HTTPException(status_code=429, headers={"Retry-After": str(decision.retry_after)})


BackgroundTask = Callable[[threading.Event], None]


def create_app(
    gateway: Gateway,
    *,
    routers: tuple[APIRouter, ...] = (),
    background: tuple[BackgroundTask, ...] = (),
) -> FastAPI:
    """Build the app. Each background task runs in a daemon thread from startup
    until shutdown sets its stop event."""

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        stop = threading.Event()
        threads = [threading.Thread(target=task, args=(stop,), daemon=True) for task in background]
        for thread in threads:
            thread.start()
        try:
            yield
        finally:
            stop.set()
            for thread in threads:
                thread.join(timeout=5)

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    for router in routers:
        app.include_router(router)
    authenticate = user_dependency(gateway.validator, gateway.revocations)
    limiter = gateway.limiter
    limits = gateway.limits

    def require_user(user: Annotated[UserContext, Depends(authenticate)]) -> UserContext:
        if limiter is not None:
            _check_limit(limiter, "user", f"{user.tenant}\x00{user.user_id}", limits.per_user)
        return user

    @app.middleware("http")
    async def assign_request_id(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        # The gateway mints the id; a client-supplied id would let a caller collide
        # with another request's audit trail.
        request.state.request_id = str(uuid.uuid4())
        if limiter is not None and request.url.path != HEALTH_PATH:
            # Before authentication, so token guessing and floods of bad tokens are
            # bounded per address without a JWKS lookup or revocation query each.
            try:
                await run_in_threadpool(
                    _check_limit, limiter, "ip", _client_address(request), limits.per_ip
                )
            except HTTPException as exc:
                response: Response = _error(request, exc.status_code, exc.headers)
                response.headers["X-Request-ID"] = request.state.request_id
                return response
        response = await call_next(request)
        response.headers["X-Request-ID"] = request.state.request_id
        return response

    @app.exception_handler(HTTPException)
    async def http_error(request: Request, exc: HTTPException) -> JSONResponse:
        status = exc.status_code if exc.status_code in _ERRORS else 503
        headers = exc.headers if status == 429 else None
        return _error(request, status, headers)

    @app.exception_handler(RequestValidationError)
    async def invalid(request: Request, _exc: RequestValidationError) -> JSONResponse:
        # The validation detail echoes input back; the client gets a fixed body.
        return _error(request, 400)

    @app.get(HEALTH_PATH)
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/v1/query")
    def query(
        body: QueryRequest,
        request: Request,
        user: Annotated[UserContext, Depends(require_user)],
    ) -> Any:
        result = gateway.agent.run(request.state.request_id, user, body.question)
        if result.error is not None or result.answer is None:
            return _error(request, result.status)
        return QueryResponse(
            request_id=request.state.request_id,
            answer=result.answer,
            citations=[
                Citation(document_id=c.document_id, chunk_id=c.chunk_id) for c in result.citations
            ],
        )

    return app


# -- production wiring ---------------------------------------------------------


def build_gateway(
    *,
    keys: KeyProvider | None,
    signer: Signer | None,
    engine: Engine | None = None,
    keycloak: KeycloakSettings | None = None,
    limits: RateLimitSettings | None = None,
    model: ChatModel | None = None,
    classifier: InjectionClassifier | None = None,
) -> Gateway:
    """Assemble the production Gateway.

    The key provider and audit signer are required. There is deliberately no
    in-memory fallback: a gateway with a process-local key would write records no
    other worker can read and audit entries no verifier can check.
    """
    if keys is None:
        raise ProductionConfigError("a KeyProvider is required")
    if signer is None:
        raise ProductionConfigError("an audit Signer is required")
    engine = engine or create_engine(database_url(), pool_pre_ping=True)
    limits = limits or RateLimitSettings.from_env()
    agent = GatewayAgent(
        AgentDeps(
            retriever=PgRetriever(engine, HashEmbedder(), keys),
            authorizer=PgAuthorizer(engine),
            # Defaults keep build_gateway usable in tests; app_from_environment
            # always passes the configured model and the trained classifier.
            model=model or FakeChatModel(),
            classifier=classifier or PhraseClassifier(),
            audit=PgAuditSink(engine, signer),
            digest=keys.audit_digest,
        )
    )
    return Gateway(
        validator=TokenValidator(keycloak or KeycloakSettings.from_env()),
        revocations=PgRevocationStore(engine),
        agent=agent,
        limiter=PgRateLimiter(engine, limits.window_seconds),
        limits=limits,
    )


def _load_component(variable: str) -> Any:
    """Build a component from a zero-argument factory named as module:attribute.

    Only modules under app. are accepted, so a misconfigured environment cannot
    pull a test double such as an ephemeral key provider into production.
    """
    spec = os.environ.get(variable)
    if not spec:
        raise ProductionConfigError(f"{variable} is not set")
    module_name, _, attr = spec.partition(":")
    if not module_name.startswith("app.") or not attr:
        raise ProductionConfigError(f"{variable} must name app.<module>:<factory>")
    try:
        factory = getattr(importlib.import_module(module_name), attr)
    except (ImportError, AttributeError) as exc:
        raise ProductionConfigError(f"{variable} does not resolve") from exc
    return factory()


def app_from_environment() -> FastAPI:
    """Uvicorn factory for the container (uvicorn --factory)."""
    production.install_pin_filter()
    engine = production.engine()
    gateway = build_gateway(
        keys=_load_component("GATEWAY_KEY_PROVIDER"),
        signer=_load_component("GATEWAY_AUDIT_SIGNER"),
        engine=engine,
        model=production.chat_model(),
        classifier=production.injection_classifier(),
    )
    sessions = production.session_terminator()

    def logout_worker(stop: threading.Event) -> None:
        # Every worker polls the queue. process_due claims rows with SKIP LOCKED,
        # so two workers never send the same logout twice.
        run_logout_worker(engine, sessions, stop)

    return create_app(
        gateway,
        routers=(scim_router(engine, sessions),),
        background=(logout_worker,),
    )


def serve() -> None:
    """Container entry point.

    The components are resolved once in the supervisor before any worker starts.
    Without this, uvicorn respawns each worker that fails the same check forever
    and the container never exits.
    """
    import uvicorn

    production.install_pin_filter()
    _load_component("GATEWAY_KEY_PROVIDER")
    _load_component("GATEWAY_AUDIT_SIGNER")
    production.chat_model()
    production.injection_classifier()
    uvicorn.run(
        "app.main:app_from_environment",
        factory=True,
        host=os.environ.get("GATEWAY_HOST", "0.0.0.0"),  # noqa: S104  # container port, published to loopback
        port=int(os.environ.get("GATEWAY_PORT", "8000")),
        workers=int(os.environ.get("GATEWAY_WORKERS", "2")),
        server_header=False,
        access_log=False,
    )


if __name__ == "__main__":
    serve()
