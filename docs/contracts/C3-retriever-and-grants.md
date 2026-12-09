# C3: Retriever contract and document grants

## Interface

`Retriever.retrieve(user: UserContext, query: str) -> RetrievalOutcome` (`app/contracts/retrieval.py`). The outcome is exactly one of:

| Outcome | Meaning | Model called |
|---|---|---|
| `Retrieved(chunks)` | One or more authorized chunks matched | Yes, after the `before_dispatch` recheck |
| `ZeroHits` | Retrieval succeeded and no authorized chunk matched | No |
| `Denied(cause)` | The store answered and confirmed a grant is absent or revoked, including a grant revoked between the candidate query and its re-verification, or the user is revoked | No |
| `PolicyFailure(cause)` | The gateway cannot tell whether a grant is valid: store error, timeout or a partial read | No |

`retrieve` does not raise for store problems; they become `PolicyFailure`. After `Denied` or `PolicyFailure` the gateway never retries with a broader query or a query without the ACL predicate.

The interface does not say how the ACL is evaluated. The first implementation is a SQL predicate (C4). A policy engine can replace it without changes to callers.

## Client responses

| Outcome | HTTP | Body |
|---|---|---|
| `Retrieved` | 200 | Answer and citations, subject to the later checks |
| `ZeroHits` | 200 | Fixed text: no accessible record answers the question. No citations |
| `Denied`, `PolicyFailure` | 403 | `{"error": "not_available", "request_id": "..."}` |

`Denied` and `PolicyFailure` produce byte-identical bodies apart from `request_id`. No response contains a document id, title or text the caller may not read, and nothing in a response depends on whether a restricted document matched the query.

## Audit

Each outcome writes its own audit decision with a `rule_id` that names the cause: `retrieval_retrieved`, `retrieval_zero_hits`, `retrieval_denied.<cause>` (`user_revoked`, `grant_absent`, `grant_revoked_during_retrieval`) and `retrieval_policy_failure.<cause>` (`store_error`, `timeout`, `partial_read`).

## Grants

- A grant names a document and a principal (a user or a group) in one tenant. Revoking sets `revoked_at`; rows are not deleted.
- The current grant row is authoritative. A permission change takes effect at the next retrieval or decision point. It does not wait for re-embedding, re-chunking or key rotation, because chunks do not carry a copy of the ACL.
- A group grant applies only when the group is in `UserContext.groups` and the user is a current member in the membership table. Requiring both means a group removal takes effect at once through SCIM even though the token still lists the group for up to 60 seconds.

## Revisions

- Each document has an `active_revision`. Retrieval returns only chunks whose revision equals it.
- Re-ingestion writes the new revision's chunks while they are invisible, then flips `active_revision` in one transaction once every chunk is written. Readers see the old revision or the new one, never a mix.
- If ingestion fails, the new chunks are deleted and `active_revision` does not move.
- Old chunks are deleted after the flip.

## Acceptance tests

`tests/contract/test_c3_retriever.py`

- Remove Bob's grant while re-ingestion is paused halfway, then query as Bob through another worker. Neither old nor replacement chunks reach Bob's model input. Alice, who keeps access, sees exactly one complete revision before and after publication.
- Run the same query with zero authorized matches and with the policy store down. The audit decisions differ, the failure path never calls the model and neither response names a restricted record.
- A grant revoked between candidate fetch and re-verification yields `Denied`; an unreadable store yields `PolicyFailure`. Both responses are identical apart from the request id.
