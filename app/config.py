"""Runtime settings read from the environment and secret files.

Passwords and client secrets are read from files under /run/secrets, never from
environment variables, which leak through process listings and container inspect.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from sqlalchemy import URL


def read_secret(path: str | os.PathLike[str]) -> str:
    return Path(path).read_text(encoding="utf-8").strip()


def database_url(database: str | None = None) -> URL:
    return URL.create(
        "postgresql+psycopg",
        username=os.environ.get("PGUSER", "gateway_owner"),
        password=read_secret(os.environ.get("PGPASSWORD_FILE", "/run/secrets/postgres_password")),
        host=os.environ.get("PGHOST", "postgres"),
        port=int(os.environ.get("PGPORT", "5432")),
        database=database or os.environ.get("PGDATABASE", "gateway"),
    )


@dataclass(frozen=True, slots=True)
class KeycloakSettings:
    base_url: str = "http://keycloak:8080"
    realm: str = "gateway"
    audience: str = "gateway-api"
    admin_client_id: str = "gateway-admin"

    @classmethod
    def from_env(cls) -> KeycloakSettings:
        d = cls()
        return cls(
            base_url=os.environ.get("KEYCLOAK_URL", d.base_url),
            realm=os.environ.get("KEYCLOAK_REALM", d.realm),
            audience=os.environ.get("KEYCLOAK_AUDIENCE", d.audience),
        )

    @property
    def issuer(self) -> str:
        return f"{self.base_url}/realms/{self.realm}"

    @property
    def jwks_url(self) -> str:
        return f"{self.issuer}/protocol/openid-connect/certs"

    @property
    def token_url(self) -> str:
        return f"{self.issuer}/protocol/openid-connect/token"


def _positive_int(name: str, default: int) -> int:
    value = int(os.environ.get(name, str(default)))
    if value < 1:
        raise ValueError(f"{name} must be at least 1")
    return value


@dataclass(frozen=True, slots=True)
class RateLimitSettings:
    """Requests allowed per window. The per-IP budget applies before the token is
    checked, so it also bounds how fast one address can probe for valid tokens."""

    window_seconds: int = 60
    per_ip: int = 120
    per_user: int = 30

    @classmethod
    def from_env(cls) -> RateLimitSettings:
        d = cls()
        return cls(
            window_seconds=_positive_int("RATE_LIMIT_WINDOW_SECONDS", d.window_seconds),
            per_ip=_positive_int("RATE_LIMIT_PER_IP", d.per_ip),
            per_user=_positive_int("RATE_LIMIT_PER_USER", d.per_user),
        )
