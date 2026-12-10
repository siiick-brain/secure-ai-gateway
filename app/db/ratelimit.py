"""Fixed-window rate limiter shared by every gateway worker.

The counter is one row per bucket and window in PostgreSQL. A counter in process
memory would give each uvicorn worker and each replica its own budget, so the
effective limit would grow with the deployment.

A fixed window lets a caller spend up to twice the limit across a window boundary.
A sliding log would close that gap at the cost of one row per request; the burst
is bounded and the table stays at one row per active bucket.
"""

from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Protocol

from sqlalchemy import Engine, delete, func, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import SQLAlchemyError

from app.db.models import RateLimitWindow

EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
# A limiter that waits on a slow database holds the request open; give up and
# fail closed instead.
_STATEMENT_TIMEOUT = text("SET LOCAL statement_timeout = '2s'")


class RateLimiterUnavailable(Exception):
    """The counter store could not answer. Callers refuse the request (503)."""


@dataclass(frozen=True, slots=True)
class RateDecision:
    allowed: bool
    retry_after: int  # whole seconds until the current window ends


class RateLimiter(Protocol):
    def hit(self, scope: str, key: str, limit: int) -> RateDecision:
        """Count one request against (scope, key) and say whether it is within limit."""
        ...


def bucket_id(scope: str, key: str) -> str:
    return hashlib.sha256(f"{scope}\x00{key}".encode()).hexdigest()


class PgRateLimiter:
    def __init__(self, engine: Engine, window_seconds: int) -> None:
        if window_seconds < 1:
            raise ValueError("window_seconds must be at least 1")
        self._engine = engine
        self._window = timedelta(seconds=window_seconds)

    def hit(self, scope: str, key: str, limit: int) -> RateDecision:
        bucket = bucket_id(scope, key)
        # The window comes from the database clock so workers on hosts with skewed
        # clocks still agree on which row they increment.
        start = func.date_bin(self._window, func.now(), EPOCH)
        upsert = (
            insert(RateLimitWindow)
            .values(bucket=bucket, window_start=start, hits=1)
            .on_conflict_do_update(
                constraint="rate_limit_windows_pkey",
                set_={"hits": RateLimitWindow.hits + 1},
            )
            .returning(RateLimitWindow.hits, RateLimitWindow.window_start, func.now())
        )
        try:
            with self._engine.begin() as conn:
                conn.execute(_STATEMENT_TIMEOUT)
                hits, window_start, now = conn.execute(upsert).one()
                conn.execute(
                    delete(RateLimitWindow).where(
                        RateLimitWindow.bucket == bucket,
                        RateLimitWindow.window_start < window_start,
                    )
                )
        except SQLAlchemyError as exc:
            raise RateLimiterUnavailable("rate limit store unavailable") from exc
        if hits <= limit:
            return RateDecision(allowed=True, retry_after=0)
        remaining = (window_start + self._window - now).total_seconds()
        return RateDecision(allowed=False, retry_after=max(1, math.ceil(remaining)))

    def purge_expired(self) -> int:
        """Delete windows that ended. Buckets that stop sending keep their last row
        until this runs; an operator schedules it."""
        try:
            with self._engine.begin() as conn:
                result = conn.execute(
                    delete(RateLimitWindow).where(
                        RateLimitWindow.window_start < func.now() - self._window
                    )
                )
        except SQLAlchemyError as exc:
            raise RateLimiterUnavailable("rate limit store unavailable") from exc
        return int(result.rowcount)
