"""Per-tenant SCIM provisioning bearer tokens (C2).

Only the SHA-256 of a token is stored, so a database dump does not hand out
provisioning rights. The token is 256 bits of randomness, which is why a plain
hash is enough here and a slow password hash is not needed.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets

from sqlalchemy import Engine, delete, select
from sqlalchemy.orm import Session

from app.db.models import ScimCredential

TOKEN_BYTES = 32
MAX_TOKEN_LENGTH = 512


def token_sha256(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def issue_token(engine: Engine, tenant: str) -> str:
    """Create or rotate the tenant's token and return it. The plaintext is never
    stored, so it can only be shown once; rotating invalidates the old token in
    the same transaction."""
    if not tenant:
        raise ValueError("tenant is required")
    token = secrets.token_urlsafe(TOKEN_BYTES)
    with Session(engine) as session, session.begin():
        session.execute(delete(ScimCredential).where(ScimCredential.tenant == tenant))
        session.add(ScimCredential(tenant=tenant, token_sha256=token_sha256(token)))
    return token


def tenant_for_token(engine: Engine, token: str) -> str | None:
    """The tenant the token belongs to, or None. The lookup is keyed by the hash:
    lookup timing depends only on a SHA-256 output the caller cannot steer
    without a preimage. compare_digest then makes the final equality check
    constant time and independent of database collation rules."""
    if not token or len(token) > MAX_TOKEN_LENGTH:
        return None
    digest = token_sha256(token)
    with engine.connect() as conn:
        row = conn.execute(
            select(ScimCredential.tenant, ScimCredential.token_sha256).where(
                ScimCredential.token_sha256 == digest
            )
        ).first()
    if row is None or not hmac.compare_digest(row.token_sha256.encode(), digest.encode()):
        return None
    return str(row.tenant)
