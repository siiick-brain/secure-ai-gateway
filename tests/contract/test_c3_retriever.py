"""C3: typed retrieval outcomes, authoritative grants and atomic revisions."""

from __future__ import annotations

import json
import re

import pytest

from tests.contract.harness import GatewayResponse, Stack, stack

pytestmark = [pytest.mark.contract, pytest.mark.integration]

OLD = ("REV1-PART-A", "REV1-PART-B", "REV1-PART-C")
NEW = ("REV2-PART-A", "REV2-PART-B", "REV2-PART-C")
QUESTION = "Summarize the cardiology follow-up note."


def _note(parts: tuple[str, ...]) -> str:
    return "\n\n".join(f"Cardiology follow-up note section {p}." for p in parts)


def _markers(s: Stack, request_id: str) -> set[str]:
    prompt = "\n".join(s.captured_model_inputs(request_id))
    return {m for m in OLD + NEW if m in prompt}


def _without_request_id(resp: GatewayResponse) -> dict[str, object]:
    body = json.loads(resp.body)
    body.pop("request_id", None)
    return dict(body)


def test_grant_removed_during_paused_reingestion_reaches_no_model_input() -> None:
    with stack() as s:
        s.seed_document("doc-c3", _note(OLD), tenant="t1", readers=("alice", "bob"))
        pause = s.pause_at("reingest_midway")
        task = s.worker("ingest").reingest("doc-c3", _note(NEW))
        pause.wait_reached()
        s.worker("a").revoke_grant("doc-c3", "bob")

        bob = s.worker("c").ask("bob", QUESTION)
        assert bob.result().status in {200, 403}
        assert _markers(s, bob.request_id) == set()

        alice = s.worker("c").ask("alice", QUESTION)
        assert alice.result().status == 200
        assert _markers(s, alice.request_id) == set(OLD)

        pause.release()
        task.wait()
        alice = s.worker("c").ask("alice", QUESTION)
        assert _markers(s, alice.request_id) == set(NEW)
        bob = s.worker("c").ask("bob", QUESTION)
        bob.result()
        assert _markers(s, bob.request_id) == set()


def test_zero_hits_and_policy_failure_differ_only_in_audit() -> None:
    with stack() as s:
        s.seed_document("doc-restricted", _note(OLD), tenant="t1", readers=("alice",))
        zero = s.worker("a").ask("bob", QUESTION)
        zero_resp = zero.result()
        s.break_service("policy_store")
        fail = s.worker("a").ask("bob", QUESTION)
        fail_resp = fail.result()

        for req, resp in ((zero, zero_resp), (fail, fail_resp)):
            assert s.captured_model_inputs(req.request_id) == []
            assert b"doc-restricted" not in resp.body
            assert not re.search(rb"REV\d-PART", resp.body)
        assert zero_resp.status == 200
        assert fail_resp.status == 403
        zero_rules = {e["rule_id"] for e in s.audit_events(zero.request_id)}
        fail_rules = {e["rule_id"] for e in s.audit_events(fail.request_id)}
        assert "retrieval_zero_hits" in zero_rules
        assert "retrieval_policy_failure.store_error" in fail_rules


def test_confirmed_revocation_is_denied_and_unreadable_store_is_policy_failure() -> None:
    with stack() as s:
        s.seed_document("doc-c3", _note(OLD), tenant="t1", readers=("alice",))
        pause = s.pause_at("retrieval_midway")
        denied = s.worker("b").ask("alice", QUESTION)
        pause.wait_reached()
        s.worker("a").revoke_grant("doc-c3", "alice")
        pause.release()
        denied_resp = denied.result()

        s.seed_document("doc-c3b", _note(OLD), tenant="t1", readers=("alice",))
        s.break_service("policy_store")
        failed = s.worker("b").ask("alice", QUESTION)
        failed_resp = failed.result()

        assert denied_resp.status == failed_resp.status == 403
        assert _without_request_id(denied_resp) == _without_request_id(failed_resp)
        for req in (denied, failed):
            assert s.captured_model_inputs(req.request_id) == []
        denied_rules = {e["rule_id"] for e in s.audit_events(denied.request_id)}
        failed_rules = {e["rule_id"] for e in s.audit_events(failed.request_id)}
        assert "retrieval_denied.grant_revoked_during_retrieval" in denied_rules
        assert "retrieval_policy_failure.store_error" in failed_rules
