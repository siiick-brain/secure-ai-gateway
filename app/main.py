"""FastAPI application and wiring.

No postponed annotations here: FastAPI reads the route signatures at definition
time, and the user dependency is a local of create_app.
"""

import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Annotated, Any

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.agent.graph import GatewayAgent
from app.auth.dependencies import TokenValidatorLike, user_dependency
from app.contracts.identity import RevocationStore, UserContext
from app.schemas.api import Citation, ErrorResponse, QueryRequest, QueryResponse

_ERRORS = {400: "invalid_request", 401: "unauthorized", 403: "not_available", 503: "unavailable"}


@dataclass(frozen=True, slots=True)
class Gateway:
    validator: TokenValidatorLike
    revocations: RevocationStore
    agent: GatewayAgent


def _error(request: Request, status: int) -> JSONResponse:
    body = ErrorResponse(
        error=_ERRORS.get(status, "unavailable"),  # type: ignore[arg-type]
        request_id=request.state.request_id,
    )
    return JSONResponse(status_code=status, content=body.model_dump())


def create_app(gateway: Gateway) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    require_user = user_dependency(gateway.validator, gateway.revocations)

    @app.middleware("http")
    async def assign_request_id(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        # The gateway mints the id; a client-supplied id would let a caller collide
        # with another request's audit trail.
        request.state.request_id = str(uuid.uuid4())
        response = await call_next(request)
        response.headers["X-Request-ID"] = request.state.request_id
        return response

    @app.exception_handler(HTTPException)
    async def http_error(request: Request, exc: HTTPException) -> JSONResponse:
        status = exc.status_code if exc.status_code in _ERRORS else 503
        return _error(request, status)

    @app.exception_handler(RequestValidationError)
    async def invalid(request: Request, _exc: RequestValidationError) -> JSONResponse:
        # The validation detail echoes input back; the client gets a fixed body.
        return _error(request, 400)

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
