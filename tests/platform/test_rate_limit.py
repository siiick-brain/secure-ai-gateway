from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import timedelta
from typing import cast

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import URL, Engine, create_engine, func, insert, select
from sqlalchemy.pool import NullPool

from app.agent.graph import AgentResult, GatewayAgent
from app.config import RateLimitSettings
from app.contracts.identity import IdentityError, UserContext
from app.db.models import RateLimitWindow
from app.db.ratelimit import PgRateLimiter, RateLimiterUnavailable, bucket_id
from app.main import Gateway, create_app

pytestmark = pytest.mark.integration

TOKENS = {
    "token-a": UserContext(user_id="sub-a", tenant="t1", groups=frozenset(), roles=frozenset()),
    "token-b": UserContext(user_id="sub-b", tenant="t1", groups=frozenset(), roles=frozenset()),
}


class StubValidator:
    def validate(self, token: str) -> UserContext:
        try:
            return TOKENS[token]
        except KeyError as exc:
            raise IdentityError("unknown token") from exc


class NeverRevoked:
    def is_revoked(self, user: UserContext) -> bool:
        return False

    def revoke(self, user_id: str, tenant: str, reason: str) -> None:
        raise AssertionError("not used")


@dataclass
class StubAgent:
    calls: list[str] = field(default_factory=list)

    def run(self, request_id: str, user: UserContext, question: str) -> AgentResult:
        self.calls.append(user.user_id)
        return AgentResult(status=200, answer="ok", citations=(), error=None)


def _app(engine: Engine, limits: RateLimitSettings, agent: StubAgent | None = None) -> FastAPI:
    return create_app(
        Gateway(
            validator=StubValidator(),
            revocations=NeverRevoked(),
            agent=cast(GatewayAgent, agent or StubAgent()),
            limiter=PgRateLimiter(engine, limits.window_seconds),
            limits=limits,
        )
    )


def _ask(client: TestClient, token: str | None) -> tuple[int, dict[str, str], dict[str, str]]:
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    resp = client.post("/v1/query", json={"question": "latest HbA1c?"}, headers=headers)
    return resp.status_code, resp.json(), dict(resp.headers)


def _broken_engine(db_url: URL) -> Engine:
    return create_engine(db_url.set(database="no_such_database"), poolclass=NullPool)


# -- limiter ---------------------------------------------------------------------


def test_limit_is_enforced_with_retry_after(engine: Engine) -> None:
    limiter = PgRateLimiter(engine, window_seconds=60)
    assert [limiter.hit("user", "a", 2).allowed for _ in range(3)] == [True, True, False]
    denied = limiter.hit("user", "a", 2)
    assert not denied.allowed
    assert 1 <= denied.retry_after <= 60
    assert limiter.hit("user", "b", 2).allowed
    assert limiter.hit("ip", "a", 2).allowed  # scopes do not share buckets


def test_workers_share_one_budget_under_concurrency(db_url: URL) -> None:
    # Two limiters with their own engines stand in for two worker processes.
    engines = [create_engine(db_url, poolclass=NullPool) for _ in range(2)]
    limiters = [PgRateLimiter(e, window_seconds=60) for e in engines]
    try:
        with ThreadPoolExecutor(6) as pool:
            results = list(
                pool.map(lambda i: limiters[i % 2].hit("user", "shared", 10).allowed, range(30))
            )
    finally:
        for e in engines:
            e.dispose()
    assert results.count(True) == 10


def test_new_window_resets_and_old_rows_are_removed(engine: Engine) -> None:
    # An exhausted window from the past stands in for waiting, so the test does
    # not depend on wall-clock timing.
    bucket = bucket_id("user", "a")
    with engine.begin() as conn:
        conn.execute(
            insert(RateLimitWindow).values(
                bucket=bucket, window_start=func.now() - timedelta(minutes=5), hits=99
            )
        )
        conn.execute(
            insert(RateLimitWindow).values(
                bucket=bucket_id("user", "idle"),
                window_start=func.now() - timedelta(minutes=5),
                hits=1,
            )
        )
    limiter = PgRateLimiter(engine, window_seconds=60)
    assert limiter.hit("user", "a", 1).allowed
    with engine.connect() as conn:
        rows = conn.execute(
            select(func.count())
            .select_from(RateLimitWindow)
            .where(RateLimitWindow.bucket == bucket)
        ).scalar_one()
    assert rows == 1
    # The idle bucket's old window is left for the purge.
    assert limiter.purge_expired() == 1


def test_bucket_holds_no_raw_key(engine: Engine) -> None:
    PgRateLimiter(engine, window_seconds=60).hit("ip", "192.0.2.7", 5)
    with engine.connect() as conn:
        buckets = conn.execute(select(RateLimitWindow.bucket)).scalars().all()
    assert buckets == [bucket_id("ip", "192.0.2.7")]
    assert "192.0.2.7" not in buckets[0]


def test_unavailable_store_raises(db_url: URL) -> None:
    with pytest.raises(RateLimiterUnavailable):
        PgRateLimiter(_broken_engine(db_url), window_seconds=60).hit("ip", "x", 5)


# -- HTTP ------------------------------------------------------------------------


def test_ip_limit_applies_before_authentication(engine: Engine) -> None:
    client = TestClient(_app(engine, RateLimitSettings(window_seconds=60, per_ip=2, per_user=50)))
    assert _ask(client, None)[0] == 401
    assert _ask(client, "token-a")[0] == 200
    status, body, headers = _ask(client, "token-a")
    assert status == 429
    assert body == {"error": "rate_limited", "request_id": headers["x-request-id"]}
    assert 1 <= int(headers["retry-after"]) <= 60
    # A flood of bad tokens is stopped by the same budget, not passed to the validator.
    assert _ask(client, "forged")[0] == 429


def test_user_limit_is_per_tenant_and_subject(engine: Engine) -> None:
    agent = StubAgent()
    client = TestClient(
        _app(engine, RateLimitSettings(window_seconds=60, per_ip=100, per_user=2), agent)
    )
    assert [_ask(client, "token-a")[0] for _ in range(3)] == [200, 200, 429]
    status, body, headers = _ask(client, "token-a")
    assert status == 429
    assert set(body) == {"error", "request_id"}
    assert "retry-after" in headers
    assert _ask(client, "token-b")[0] == 200
    # The limited request never reached the agent.
    assert agent.calls == ["sub-a", "sub-a", "sub-b"]


def test_limiter_outage_fails_closed(db_url: URL) -> None:
    agent = StubAgent()
    client = TestClient(_app(_broken_engine(db_url), RateLimitSettings(), agent))
    status, body, headers = _ask(client, "token-a")
    assert status == 503
    assert body == {"error": "unavailable", "request_id": headers["x-request-id"]}
    assert "retry-after" not in headers
    assert agent.calls == []


def test_health_is_not_rate_limited(engine: Engine) -> None:
    client = TestClient(_app(engine, RateLimitSettings(window_seconds=60, per_ip=1, per_user=1)))
    for _ in range(3):
        assert client.get("/healthz").status_code == 200
