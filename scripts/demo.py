"""First milestone demo.

Two users in one tenant. The restricted record is the closest match to Bob's
question, yet only the shared record reaches the model. A second request is paused
mid-generation while another worker revokes Bob's grant; the answer is withheld and
the audit trail says why without holding any prompt or record text.

Run: docker compose --profile test run --rm --entrypoint python tests scripts/demo.py
"""

from __future__ import annotations

import re

from app.rag.embeddings import HashEmbedder
from tests.contract.harness import stack

QUESTION = "What did the oncology consult recommend?"
RESTRICTED = "The oncology consult did recommend chemotherapy."
SHARED = "Oncology follow-up is pending review."


def _similarity(a: str, b: str) -> float:
    e = HashEmbedder()
    return sum(x * y for x, y in zip(e.embed(a), e.embed(b), strict=True))


def _records_in(prompt: str) -> list[str]:
    return re.findall(
        r'<untrusted_record chunk_id="[^"]+">\n(.*?)\n</untrusted_record>', prompt, re.S
    )


def main() -> None:
    with stack() as s:
        s.seed_document(
            "restricted-oncology-note",
            RESTRICTED,
            tenant="t1",
            readers=("alice",),
        )
        s.seed_document(
            "shared-oncology-summary",
            SHARED,
            tenant="t1",
            readers=("alice", "bob"),
        )
        print(f"Similarity to the question: restricted {_similarity(QUESTION, RESTRICTED):.2f},")
        print(f"  shared {_similarity(QUESTION, SHARED):.2f}")
        print(f"Bob asks: {QUESTION!r}")
        first = s.worker("a").ask("bob", QUESTION)
        resp = first.result()
        print(f"  status {resp.status}, answer {resp.answer!r}, citations {list(resp.citations)}")
        for prompt in s.captured_model_inputs(first.request_id):
            for record in _records_in(prompt):
                print(f"  record sent to the model: {record!r}")
        leaked = any("chemotherapy" in p for p in s.captured_model_inputs(first.request_id))
        print(f"  restricted record reached the model: {leaked}")

        print("\nBob asks again; worker b revokes his grant while the answer is being generated")
        pause = s.pause_at("generation")
        second = s.worker("a").ask("bob", QUESTION)
        pause.wait_reached()
        s.worker("b").revoke_grant("shared-oncology-summary", "bob")
        pause.release()
        resp = second.result()
        print(f"  status {resp.status}, answer {resp.answer!r}, citations {list(resp.citations)}")
        print("  audit trail for this request:")
        for event in s.audit_events(second.request_id):
            print(f"    seq {event['seq']:>3}  {event['decision']:<22} {event['rule_id']}")
        rows = b"".join(s.raw_audit_rows("t1"))
        print(f"  audit rows contain question or record text: {b'oncology' in rows.lower()}")


if __name__ == "__main__":
    main()
