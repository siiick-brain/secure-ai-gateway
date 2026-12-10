from __future__ import annotations

import ast
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine

from app.config import KeycloakSettings, RateLimitSettings
from app.db.ratelimit import PgRateLimiter
from app.main import _load_component, app_from_environment, build_gateway
from app.main import create_app as create_gateway_app
from app.production import ProductionConfigError
from tests.crypto.ephemeral import EphemeralKeyProvider

APP = Path(__file__).resolve().parents[2] / "app"


class UnusedSigner:
    """These tests never reach an audit write, so the signer is never called."""

    key_id = "unused"

    def sign(self, data: bytes) -> bytes:
        raise AssertionError("the audit signer should not be called here")


def test_application_code_never_imports_tests() -> None:
    offenders = []
    for path in APP.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            offenders += [f"{path.name}: {n}" for n in names if n.split(".")[0] == "tests"]
    assert offenders == []


def test_factory_refuses_to_start_without_keys_or_signer() -> None:
    with pytest.raises(ProductionConfigError, match="KeyProvider"):
        build_gateway(keys=None, signer=UnusedSigner())
    with pytest.raises(ProductionConfigError, match="Signer"):
        build_gateway(keys=EphemeralKeyProvider(), signer=None)


def test_environment_factory_refuses_missing_components(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GATEWAY_KEY_PROVIDER", raising=False)
    monkeypatch.delenv("GATEWAY_AUDIT_SIGNER", raising=False)
    with pytest.raises(ProductionConfigError, match="GATEWAY_KEY_PROVIDER is not set"):
        app_from_environment()


@pytest.mark.parametrize(
    "spec",
    [
        "tests.crypto.ephemeral:EphemeralKeyProvider",
        "app.crypto.envelope",
        "app.no_such_module:factory",
        "app.crypto.envelope:no_such_factory",
        "os:getcwd",
    ],
)
def test_component_must_be_a_factory_under_app(monkeypatch: pytest.MonkeyPatch, spec: str) -> None:
    monkeypatch.setenv("GATEWAY_KEY_PROVIDER", spec)
    with pytest.raises(ProductionConfigError):
        _load_component("GATEWAY_KEY_PROVIDER")


def test_rate_limit_settings_reject_non_positive(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RATE_LIMIT_PER_USER", "0")
    with pytest.raises(ValueError, match="RATE_LIMIT_PER_USER"):
        RateLimitSettings.from_env()
    monkeypatch.setenv("RATE_LIMIT_PER_USER", "7")
    assert RateLimitSettings.from_env().per_user == 7


def test_keycloak_settings_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KEYCLOAK_URL", "http://idp.internal:8080")
    settings = KeycloakSettings.from_env()
    assert settings.issuer == "http://idp.internal:8080/realms/gateway"


@pytest.mark.integration
def test_production_gateway_wires_the_shared_limiter(engine: Engine) -> None:
    gateway = build_gateway(
        keys=EphemeralKeyProvider(),
        signer=UnusedSigner(),
        engine=engine,
        keycloak=KeycloakSettings(),
        limits=RateLimitSettings(window_seconds=60, per_ip=2, per_user=2),
    )
    assert isinstance(gateway.limiter, PgRateLimiter)
    client = TestClient(create_gateway_app(gateway))
    assert client.get("/healthz").json() == {"status": "ok"}
    statuses = [client.post("/v1/query", json={"question": "hi"}).status_code for _ in range(3)]
    assert statuses == [401, 401, 429]
