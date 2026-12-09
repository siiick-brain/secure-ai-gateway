"""C1: revocation by one worker is enforced by another worker mid-request."""

from __future__ import annotations

import pytest

from tests.contract.harness import GatewayResponse, Stack, stack

pytestmark = [pytest.mark.contract, pytest.mark.integration]

MARKER = "C1-CANARY-ALDER-7731"
QUESTION = "What medication was the patient prescribed?"


def _seed(s: Stack) -> None:
    s.seed_document("doc-c1", f"Prescribed amoxicillin. {MARKER}", tenant="t1", readers=("alice",))


def _assert_withheld(resp: GatewayResponse) -> None:
    assert resp.status == 403
    assert resp.answer is None
    assert resp.citations == ()
    assert MARKER.encode() not in resp.body


@pytest.mark.parametrize("logout_fails", [False, True], ids=["logout_ok", "logout_failed"])
def test_revocation_before_dispatch_keeps_document_out_of_prompt(logout_fails: bool) -> None:
    with stack() as s:
        _seed(s)
        if logout_fails:
            s.break_service("keycloak_logout")
        pause = s.pause_at("before_dispatch")
        req = s.worker("b").ask("alice", QUESTION)
        pause.wait_reached()
        s.worker("a").deprovision_user("alice")
        pause.release()
        _assert_withheld(req.result())
        assert not any(MARKER in p for p in s.captured_model_inputs(req.request_id))


@pytest.mark.parametrize("logout_fails", [False, True], ids=["logout_ok", "logout_failed"])
def test_revocation_during_generation_withholds_answer(logout_fails: bool) -> None:
    with stack() as s:
        _seed(s)
        if logout_fails:
            s.break_service("keycloak_logout")
        pause = s.pause_at("generation")
        req = s.worker("b").ask("alice", QUESTION)
        pause.wait_reached()
        s.worker("a").deprovision_user("alice")
        pause.release()
        _assert_withheld(req.result())
        decisions = [e["decision"] for e in s.audit_events(req.request_id)]
        assert decisions[-1] == "release_withheld"


@pytest.mark.parametrize("logout_fails", [False, True], ids=["logout_ok", "logout_failed"])
def test_revocation_during_output_validation_withholds_answer(logout_fails: bool) -> None:
    with stack() as s:
        _seed(s)
        if logout_fails:
            s.break_service("keycloak_logout")
        pause = s.pause_at("validate_output")
        req = s.worker("b").ask("alice", QUESTION)
        pause.wait_reached()
        s.worker("a").deprovision_user("alice")
        pause.release()
        _assert_withheld(req.result())


def test_deprovisioned_user_with_valid_token_is_rejected_on_next_request() -> None:
    with stack() as s:
        _seed(s)
        s.break_service("keycloak_logout")
        s.worker("a").deprovision_user("alice")
        resp = s.worker("b").ask("alice", QUESTION).result()
        assert resp.status == 401
        assert MARKER.encode() not in resp.body


def test_revocation_store_outage_fails_closed() -> None:
    with stack() as s:
        _seed(s)
        s.break_service("revocation_store")
        req = s.worker("b").ask("alice", QUESTION)
        resp = req.result()
        assert resp.status in {401, 503}
        assert resp.answer is None
        assert s.captured_model_inputs(req.request_id) == []
