"""FastAPI application and wiring.

No postponed annotations here: FastAPI reads the route signatures at definition
time, and the user dependency is a local of create_app.
"""

import uuid
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from typing import Annotated, Any

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from app.agent.graph import GatewayAgent
from app.auth.dependencies import TokenValidatorLike, user_dependency
from app.config import RateLimitSettings
from app.contracts.identity import RevocationStore, UserContext
from app.db.ratelimit import RateLimiter, RateLimiterUnavailable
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
    # None turns limiting off, for test stacks that predate the limiter. A
    # deployed gateway always passes one.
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


def create_app(gateway: Gateway) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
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
