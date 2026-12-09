"""D1: plaintext stays out of storage and logs; rotation survives a crash."""

from __future__ import annotations

import pytest

from tests.contract.harness import stack

pytestmark = [pytest.mark.contract, pytest.mark.integration]

PHRASE = "D1-PHRASE-QUINCE-HARBOUR-8817"


def test_distinctive_phrase_appears_only_in_permitted_stores() -> None:
    with stack() as s:
        s.seed_document("doc-d1", f"Vaccination record. {PHRASE}", tenant="t1", readers=("alice",))
        req = s.worker("a").ask("alice", "Which vaccination is recorded?")
        assert req.result().status == 200
        found = {store: n for store, n in s.find_plaintext(PHRASE).items() if n}
        assert set(found) <= {"model_input_capture"}, found
        assert found, "the phrase should reach the model input for an authorized user"


def test_interrupted_rotation_recovers_and_documents_stay_readable() -> None:
    with stack() as s:
        docs = [f"doc-rot-{i}" for i in range(250)]
        for d in docs:
            s.seed_document(d, f"Immunization {d} recorded.", tenant="t1", readers=("alice",))
        before = s.kek_versions_in_use()
        assert len(before) == 1

        pause = s.pause_at("key_rotation_midway")
        s.worker("ops").rotate_keys()
        pause.wait_reached()
        assert len(s.kek_versions_in_use()) == 2
        s.restart_gateway()

        for d in (docs[0], docs[-1]):
            assert s.worker("a").ask("alice", f"Was {d} recorded?").result().status == 200
        s.worker("ops").rotate_keys().wait()
        after = s.kek_versions_in_use()
        assert len(after) == 1
        assert after != before

        for pin in s.hsm_pins():
            assert not any(s.find_plaintext(pin).values())
