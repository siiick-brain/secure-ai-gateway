"""Audit entry schema and sink contract (C5).

An entry carries identifiers, a decision, a rule id and keyed digests. It never
carries prompt text, answer text or record text. The schema is closed: any field
not declared here is rejected, which is how a careless caller is stopped from
logging a prompt "just for debugging".
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Protocol

SCHEMA_VERSION = 1
TIMESTAMP_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"
GENESIS_HASH = "0" * 64

# Fields covered by entry_hash and the signature, in canonical JSON. entry_hash and
# signature are excluded because they are computed from these.
SIGNED_FIELDS = (
    "schema_version",
    "tenant",
    "seq",
    "prev_hash",
    "created_at",
    "request_id",
    "user_id",
    "decision",
    "rule_id",
    "digests",
    "key_id",
)

# HMAC-SHA256 digests, hex encoded. Keys outside this set are rejected.
DIGEST_KEYS = frozenset(
    {"query_hmac", "prompt_hmac", "answer_hmac", "chunk_set_hmac", "document_refs_hmac"}
)


class Decision(StrEnum):
    RETRIEVAL = "retrieval"
    GUARD = "guard"
    AUTHZ_BEFORE_DISPATCH = "authz_before_dispatch"
    OUTPUT_VALIDATION = "output_validation"
    AUTHZ_BEFORE_RELEASE = "authz_before_release"
    RELEASE_ALLOWED = "release_allowed"
    RELEASE_WITHHELD = "release_withheld"
    DEPROVISION = "deprovision"
    KEY_ROTATION = "key_rotation"


@dataclass(frozen=True, slots=True)
class AuditEvent:
    """What a caller submits. The sink assigns seq, prev_hash, key_id, entry_hash
    and signature inside the append transaction."""

    tenant: str
    request_id: str
    user_id: str
    decision: Decision
    rule_id: str
    created_at: datetime
    digests: Mapping[str, str | tuple[str, ...]]


@dataclass(frozen=True, slots=True)
class AuditReceipt:
    tenant: str
    seq: int
    entry_hash: str


class ProhibitedAuditField(ValueError):
    """A digest key outside DIGEST_KEYS, a naive timestamp or free text where a
    digest belongs."""


class AuditSinkError(Exception):
    """The entry is not durably recorded. The caller must withhold the answer."""


class AuditSink(Protocol):
    def append(self, event: AuditEvent) -> AuditReceipt:
        """Returns only after the entry and the chain head advance have committed
        in one transaction."""
        ...
