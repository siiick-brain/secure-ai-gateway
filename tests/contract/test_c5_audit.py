"""C5: per-tenant hash chain, tamper detection and audit-before-release."""

from __future__ import annotations

import pytest

from tests.contract.harness import TamperAction, stack

pytestmark = [pytest.mark.contract, pytest.mark.integration]

MARKER = "C5-MARKER-ROWAN-2290"


def test_concurrent_appenders_with_rollback_form_one_chain() -> None:
    with stack() as s:
        s.audit_append_concurrently("t1", appenders=8, entries_each=25, roll_back_one=True)
        s.audit_append_concurrently("t2", appenders=4, entries_each=25, roll_back_one=False)
        assert s.verify_audit("t1") == []
        assert s.verify_audit("t2") == []


@pytest.mark.parametrize("action", ["edit", "delete", "reorder"])
def test_tampering_is_detected(action: TamperAction) -> None:
    with stack() as s:
        s.audit_append_concurrently("t1", appenders=2, entries_each=10, roll_back_one=False)
        s.checkpoint_audit("t1")
        s.tamper_audit("t1", action)
        assert s.verify_audit("t1") != []


def test_deleting_checkpointed_tail_is_detected() -> None:
    with stack() as s:
        s.audit_append_concurrently("t1", appenders=2, entries_each=10, roll_back_one=False)
        s.checkpoint_audit("t1")
        s.tamper_audit("t1", "delete_checkpointed_tail")
        assert s.verify_audit("t1") != []


def test_audit_sink_failure_before_release_withholds_answer() -> None:
    with stack() as s:
        s.seed_document("doc-c5", f"Allergy: penicillin. {MARKER}", tenant="t1", readers=("alice",))
        pause = s.pause_at("record_release")
        req = s.worker("a").ask("alice", "Which allergy is recorded?")
        pause.wait_reached()
        s.break_service("audit_sink")
        pause.release()
        resp = req.result()
        assert resp.status == 503
        assert resp.answer is None
        assert resp.citations == ()
        assert MARKER.encode() not in resp.body


def test_audit_entries_hold_no_prompt_or_record_text() -> None:
    with stack() as s:
        s.seed_document("doc-c5", f"Allergy: penicillin. {MARKER}", tenant="t1", readers=("alice",))
        question = "Which allergy is recorded for the synthetic patient?"
        req = s.worker("a").ask("alice", question)
        assert req.result().status == 200
        assert s.audit_events(req.request_id)
        for row in s.raw_audit_rows("t1"):
            assert MARKER.encode() not in row
            assert b"penicillin" not in row
            assert question.encode() not in row
