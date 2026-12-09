"""Retriever contract (C3).

The retriever returns one of four typed outcomes. Callers branch on the type and
never see how the ACL was evaluated, so a SQL predicate and a policy engine call are
interchangeable behind this interface.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

from app.contracts.identity import UserContext


@dataclass(frozen=True, slots=True)
class Chunk:
    chunk_id: str
    document_id: str
    revision: int
    classification: str
    text: str


@dataclass(frozen=True, slots=True)
class Retrieved:
    chunks: tuple[Chunk, ...]

    def __post_init__(self) -> None:
        if not self.chunks:
            raise ValueError("Retrieved needs at least one chunk; use ZeroHits")


@dataclass(frozen=True, slots=True)
class ZeroHits:
    """Retrieval succeeded and nothing the user may read matched."""


class DenialCause(StrEnum):
    USER_REVOKED = "user_revoked"
    GRANT_ABSENT = "grant_absent"
    GRANT_REVOKED_DURING_RETRIEVAL = "grant_revoked_during_retrieval"


@dataclass(frozen=True, slots=True)
class Denied:
    """The store answered and confirmed a grant is absent or revoked."""

    cause: DenialCause


class FailureCause(StrEnum):
    STORE_ERROR = "store_error"
    TIMEOUT = "timeout"
    PARTIAL_READ = "partial_read"


@dataclass(frozen=True, slots=True)
class PolicyFailure:
    """The gateway could not determine whether a grant is valid."""

    cause: FailureCause


RetrievalOutcome = Retrieved | ZeroHits | Denied | PolicyFailure


class Retriever(Protocol):
    def retrieve(self, user: UserContext, query: str) -> RetrievalOutcome:
        """Must not raise for store errors: those become PolicyFailure. Must never
        retry with a broader query when the authorized query fails."""
        ...
