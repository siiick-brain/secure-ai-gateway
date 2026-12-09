"""Caller identity and revocation (contract C1).

Every component below the HTTP layer receives a UserContext. None of them sees the
raw token or its claims dict, so a component cannot read a claim that validation
did not check.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

ACCESS_TOKEN_TTL_SECONDS = 60


@dataclass(frozen=True, slots=True)
class UserContext:
    user_id: str
    tenant: str
    groups: frozenset[str]
    roles: frozenset[str]

    def __post_init__(self) -> None:
        if not self.user_id or not self.tenant:
            raise ValueError("user_id and tenant are required")


class IdentityError(Exception):
    """The token or its claims cannot produce a UserContext. Maps to 401."""


def user_context_from_claims(claims: Mapping[str, object]) -> UserContext:
    """Build a UserContext from claims that already passed signature, issuer,
    audience and expiry checks. A missing or malformed groups claim raises
    IdentityError: an empty group set must come from the IdP, never from a
    default."""
    raise NotImplementedError


class RevocationStoreUnavailable(Exception):
    """The shared revocation store could not answer. Callers fail closed."""


class RevocationStore(Protocol):
    """Shared by every gateway worker. Backed by the revocations table, never by
    process memory, so a revocation committed by one worker is visible to all."""

    def is_revoked(self, user: UserContext) -> bool: ...

    def revoke(self, user_id: str, tenant: str, reason: str) -> None: ...


class DecisionPoint(StrEnum):
    BEFORE_DISPATCH = "before_dispatch"
    BEFORE_RELEASE = "before_release"


class Recheck(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    UNKNOWN = "unknown"


class Authorizer(Protocol):
    """Rechecks revocation and every source document grant at a decision point.
    UNKNOWN means the store could not answer and is handled exactly like DENY
    for the client, while the audit record keeps the difference."""

    def recheck(
        self, user: UserContext, document_ids: frozenset[str], point: DecisionPoint
    ) -> Recheck: ...
