"""Turn validated token claims into a UserContext (C1)."""

from __future__ import annotations

from collections.abc import Mapping

from app.contracts.identity import IdentityError, UserContext


def _str_list(value: object) -> list[str] | None:
    if isinstance(value, list) and all(isinstance(v, str) for v in value):
        return list(value)
    return None


def user_context_from_claims(claims: Mapping[str, object]) -> UserContext:
    """Claims must already have passed signature, issuer, audience and expiry
    checks. A missing groups claim is an error, never an empty set: if the IdP
    mapper breaks, users must lose access rather than silently change what they
    can see."""
    sub = claims.get("sub")
    tenant = claims.get("tenant")
    groups = _str_list(claims.get("groups"))
    if not isinstance(sub, str) or not sub:
        raise IdentityError("missing sub")
    if not isinstance(tenant, str) or not tenant:
        raise IdentityError("missing tenant")
    if groups is None:
        raise IdentityError("missing or malformed groups")
    realm_access = claims.get("realm_access")
    roles: list[str] = []
    if isinstance(realm_access, dict):
        roles = _str_list(realm_access.get("roles")) or []
    return UserContext(
        user_id=sub,
        tenant=tenant,
        groups=frozenset(g.removeprefix("/") for g in groups),
        roles=frozenset(roles),
    )
