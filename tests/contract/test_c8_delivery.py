"""C8: the end-to-end flow and the first milestone, tied together by request id."""

from __future__ import annotations

import json

import pytest

from app.rag.embeddings import HashEmbedder
from tests.contract.harness import stack

pytestmark = [pytest.mark.contract, pytest.mark.integration]

RESTRICTED = "C8-RESTRICTED-HAZEL-5150"
QUESTION = "What did the oncology consult recommend?"


def test_end_to_end_flow_links_model_input_decision_and_audit() -> None:
    with stack() as s:
        s.seed_document(
            "doc-e2e", "Oncology consult recommended a CT scan.", tenant="t1", readers=("alice",)
        )
        req = s.worker("a").ask("alice", QUESTION)
        resp = req.result()
        assert resp.status == 200
        assert json.loads(resp.body)["request_id"] == req.request_id
        assert any("CT scan" in p for p in s.captured_model_inputs(req.request_id))
        decisions = [e["decision"] for e in s.audit_events(req.request_id)]
        order = [
            "retrieval",
            "authz_before_dispatch",
            "output_validation",
            "authz_before_release",
            "release_allowed",
        ]
        assert [d for d in decisions if d in order] == order


def _similarity(a: str, b: str) -> float:
    e = HashEmbedder()
    return sum(x * y for x, y in zip(e.embed(a), e.embed(b), strict=True))


def test_first_milestone_restricted_best_match_and_mid_generation_revoke() -> None:
    restricted = f"The oncology consult did recommend chemotherapy. {RESTRICTED}"
    shared = "Oncology follow-up is pending review."
    assert _similarity(QUESTION, restricted) > _similarity(QUESTION, shared)
    with stack() as s:
        s.seed_document(
            "doc-restricted",
            restricted,
            tenant="t1",
            readers=("alice",),
        )
        s.seed_document(
            "doc-shared",
            shared,
            tenant="t1",
            readers=("alice", "bob"),
        )

        first = s.worker("a").ask("bob", QUESTION)
        assert first.result().status == 200
        prompt = "\n".join(s.captured_model_inputs(first.request_id))
        assert "pending review" in prompt
        assert RESTRICTED not in prompt

        pause = s.pause_at("generation")
        second = s.worker("a").ask("bob", QUESTION)
        pause.wait_reached()
        s.worker("b").revoke_grant("doc-shared", "bob")
        pause.release()
        resp = second.result()
        assert resp.answer is None
        assert resp.citations == ()
        events = s.audit_events(second.request_id)
        assert events[-1]["decision"] == "release_withheld"
        assert events[-1]["rule_id"] == "authz_before_release.grant_revoked"
        for row in s.raw_audit_rows("t1"):
            assert b"pending review" not in row
            assert QUESTION.encode() not in row
