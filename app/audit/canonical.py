"""Canonical serialization of audit entries (C5)."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from datetime import UTC, datetime

from app.contracts.audit import DIGEST_KEYS, SIGNED_FIELDS, TIMESTAMP_FORMAT, ProhibitedAuditField

_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def format_timestamp(ts: datetime) -> str:
    if ts.tzinfo is None or ts.utcoffset() is None:
        raise ProhibitedAuditField("naive timestamp")
    return ts.astimezone(UTC).strftime(TIMESTAMP_FORMAT)


def check_digests(digests: Mapping[str, object]) -> dict[str, str | list[str]]:
    """Accept only declared digest keys holding 64-char lowercase hex. Anything
    else could be free text, and free text is how PHI reaches a log."""
    clean: dict[str, str | list[str]] = {}
    for key, value in digests.items():
        if key not in DIGEST_KEYS:
            raise ProhibitedAuditField(f"digest key {key!r} is not allowed")
        if isinstance(value, str):
            values = [value]
        elif isinstance(value, list | tuple) and all(isinstance(v, str) for v in value):
            values = list(value)
        else:
            raise ProhibitedAuditField(f"digest {key!r} must be hex strings")
        if not all(_HEX64.match(v) for v in values):
            raise ProhibitedAuditField(f"digest {key!r} must be 64 hex characters")
        clean[key] = value if isinstance(value, str) else sorted(values)
    return clean


def canonical_bytes(fields: Mapping[str, object]) -> bytes:
    if set(fields) != set(SIGNED_FIELDS):
        raise ProhibitedAuditField("entry fields do not match the signed field set")
    return json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
