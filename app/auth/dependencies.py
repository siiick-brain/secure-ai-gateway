"""FastAPI dependency that every query passes before any other work (C1)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Annotated, Protocol

from fastapi import Header, HTTPException

from app.contracts.identity import (
    IdentityError,
    RevocationStore,
    RevocationStoreUnavailable,
    UserContext,
)


class TokenValidatorLike(Protocol):
    def validate(self, token: str) -> UserContext: ...


def user_dependency(
    validator: TokenValidatorLike, revocations: RevocationStore
) -> Callable[..., UserContext]:
    def require_user(authorization: Annotated[str | None, Header()] = None) -> UserContext:
        if authorization is None or not authorization.startswith("Bearer "):
            raise HTTPException(status_code=401)
        try:
            user = validator.validate(authorization.removeprefix("Bearer ").strip())
        except IdentityError as exc:
            raise HTTPException(status_code=401) from exc
        try:
            revoked = revocations.is_revoked(user)
        except RevocationStoreUnavailable as exc:
            raise HTTPException(status_code=503) from exc
        if revoked:
            raise HTTPException(status_code=401)
        return user

    return require_user
