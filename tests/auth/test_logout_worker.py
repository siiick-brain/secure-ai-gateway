"""Logout retry worker: backoff, success, bounded attempts and what it logs."""

from __future__ import annotations

import logging
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from app.auth.deprovision import deprovision_user, retry_delay
from app.auth.keycloak_admin import LogoutError
from app.auth.logout_worker import RunResult, failure_code, process_due
from app.db.models import LogoutRetry, User
from tests.auth.fakes import RecordingSessions

pytestmark = pytest.mark.integration

SUBJECT = "6f1c2a8e-0000-4000-8000-000000000001"
T0 = datetime(2026, 12, 9, 12, 0, tzinfo=UTC)


def at(moment: datetime) -> Callable[[], datetime]:
    return lambda: moment


class _Explodes:
    def logout(self, subject: str) -> None:
        raise RuntimeError(f"unexpected failure for {subject}")


class _Fails:
    def logout(self, subject: str) -> None:
        try:
            raise ConnectionRefusedError(f"cannot reach idp for {subject}")
        except ConnectionRefusedError as exc:
            raise LogoutError("ConnectionRefusedError") from exc


def _queued_user(engine: Engine, *, active: bool = False) -> uuid.UUID:
    """A deprovisioned user whose first logout failed, as deprovision_user leaves it."""
    user_id = uuid.uuid4()
    with Session(engine) as s, s.begin():
        s.add(User(id=user_id, tenant="t1", user_name="carol", external_id=SUBJECT))
    deprovision_user(engine, "t1", user_id, RecordingSessions(engine, fail=True))
    if active:
        with Session(engine) as s, s.begin():
            row = s.get(User, user_id)
            assert row is not None
            row.active = True
    with Session(engine) as s, s.begin():
        queued = s.execute(select(LogoutRetry)).scalar_one()
        queued.next_attempt_at = T0
    return user_id


def _queue(engine: Engine) -> list[LogoutRetry]:
    with Session(engine) as s:
        return list(s.execute(select(LogoutRetry)).scalars())


def test_rows_not_yet_due_are_left_alone(engine: Engine) -> None:
    _queued_user(engine)
    sessions = RecordingSessions(engine)
    result = process_due(engine, sessions, now=at(T0 - timedelta(seconds=1)))
    assert result.succeeded == 0
    assert sessions.calls == []
    assert len(_queue(engine)) == 1


def test_success_deletes_the_row(engine: Engine) -> None:
    _queued_user(engine)
    sessions = RecordingSessions(engine)
    result = process_due(engine, sessions, now=at(T0))
    assert result.succeeded == 1
    assert sessions.calls == [SUBJECT]
    assert _queue(engine) == []


def test_failure_backs_off_exponentially(engine: Engine) -> None:
    _queued_user(engine)
    now = T0
    for attempt in range(1, 4):
        result = process_due(engine, _Fails(), now=at(now))
        assert result.failed == 1
        (row,) = _queue(engine)
        assert row.attempts == attempt
        assert row.next_attempt_at == now + retry_delay(attempt)
        assert row.last_error_code == "ConnectionRefusedError"
        # Nothing happens again until the backoff has passed.
        assert process_due(engine, _Fails(), now=at(now)).failed == 0
        now = row.next_attempt_at


def test_backoff_is_capped() -> None:
    assert retry_delay(0) == timedelta(seconds=2)
    assert retry_delay(3) == timedelta(seconds=16)
    assert retry_delay(30) == timedelta(minutes=5)


def test_attempts_are_bounded(engine: Engine) -> None:
    _queued_user(engine)
    now = T0
    for _ in range(3):
        result = process_due(engine, _Fails(), now=at(now), max_attempts=3)
        now += timedelta(hours=1)
    assert result.exhausted == 1
    (row,) = _queue(engine)
    assert row.attempts == 3
    assert row.completed_at is not None
    assert process_due(engine, _Fails(), now=at(now + timedelta(days=1))) == RunResult()


def test_unexpected_errors_count_as_attempts(engine: Engine) -> None:
    _queued_user(engine)
    result = process_due(engine, _Explodes(), now=at(T0))
    assert result.failed == 1
    (row,) = _queue(engine)
    assert (row.attempts, row.last_error_code) == (1, "RuntimeError")


def test_reactivated_user_row_is_dropped(engine: Engine) -> None:
    _queued_user(engine, active=True)
    sessions = RecordingSessions(engine)
    result = process_due(engine, sessions, now=at(T0))
    assert result.dropped == 1
    assert sessions.calls == []
    assert _queue(engine) == []


def test_logs_carry_only_failure_class_names(
    engine: Engine, caplog: pytest.LogCaptureFixture
) -> None:
    _queued_user(engine)
    with caplog.at_level(logging.WARNING, logger="app.auth.logout_worker"):
        process_due(engine, _Explodes(), now=at(T0))
        process_due(engine, _Fails(), now=at(T0 + timedelta(hours=1)))
    assert caplog.records
    for record in caplog.records:
        assert SUBJECT not in record.getMessage()
        assert "carol" not in record.getMessage()
    assert [r.getMessage().rsplit(": ", 1)[1] for r in caplog.records] == [
        "RuntimeError",
        "ConnectionRefusedError",
    ]


def test_failure_code_prefers_the_cause() -> None:
    try:
        try:
            raise TimeoutError("secret detail")
        except TimeoutError as inner:
            raise LogoutError("x") from inner
    except LogoutError as exc:
        assert failure_code(exc) == "TimeoutError"
    assert failure_code(ValueError("subject-123")) == "ValueError"
