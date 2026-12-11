# C5: Audit log

## Entry schema

Defined in `app/contracts/audit.py`. One row per entry in `audit_log`.

| Field | Type | Notes |
|---|---|---|
| `schema_version` | int | 1 |
| `tenant` | string | Chain scope |
| `seq` | int | 1, 2, 3 ... per tenant, no gaps |
| `prev_hash` | hex string | `entry_hash` of `seq - 1`; 64 zeros for `seq = 1` |
| `created_at` | string | UTC, `YYYY-MM-DDTHH:MM:SS.ffffffZ` |
| `request_id` | UUID string | Same id as the model capture and the HTTP response |
| `user_id` | string | `UserContext.user_id` |
| `decision` | enum | `Decision` in the contract module |
| `rule_id` | string | Specific cause, for example `retrieval_denied.grant_revoked_during_retrieval` |
| `digests` | object | Keys from `DIGEST_KEYS` only; values are hex HMAC-SHA256 or a sorted list of them |
| `key_id` | string | Signing key that produced `signature` |
| `entry_hash` | hex string | SHA-256 of the canonical bytes |
| `signature` | base64 string | Ed25519 over the canonical bytes |

The schema is closed. The sink rejects an entry with an unknown field, an unknown digest key, a naive timestamp or a digest value that is not 64 hex characters. There is no free-text field.

## No PHI and no prompt text

Entries never contain prompt text, answer text, query text, chunk text, document titles or any other record content. Guard, authorization and release entries carry decision, rule id, user id, request id and digests only.

Digests are HMAC-SHA256 under a per-tenant audit digest key held by the `KeyProvider` (D1). A plain SHA-256 of a short clinical question can be reversed by guessing candidate questions; a keyed digest cannot be checked without the key. An investigator with the key can still confirm that a given prompt or document produced a given entry.

## Canonical serialization

The canonical bytes are the UTF-8 encoding of a JSON object holding exactly the fields in `SIGNED_FIELDS`, serialized with keys sorted, separators `,` and `:` with no whitespace, `ensure_ascii=False` and timestamps already formatted as strings in the format above. `entry_hash` and `signature` are not part of the canonical bytes because they are computed from them.

## Chain and concurrency

- One chain per tenant. `audit_chain_head(tenant, seq, entry_hash)` holds the head.
- An append runs in one transaction: lock the tenant's head row with `SELECT ... FOR UPDATE`, compute `seq` and `prev_hash` from it, insert the signed entry, advance the head, commit. Appends to one tenant serialize on that row lock; different tenants do not block each other.
- If the transaction rolls back, neither the entry nor the head advance survives, so the next appender reuses the same `seq` and no gap or fork appears.
- `audit_log` has a unique constraint on `(tenant, seq)` and a trigger that rejects `UPDATE` and `DELETE`. The application role has `INSERT` and `SELECT` only.

## Checkpoints

A separate checkpointer process signs `(tenant, seq, entry_hash, created_at)` of the current head with its own Ed25519 key every 60 seconds or every 100 entries per tenant, whichever comes first. It writes the checkpoint to `audit_checkpoint`, which the application role cannot modify. It also appends it to a file on a separate volume that the gateway does not mount.

The verifier checks every entry's hash, signature, `seq` continuity and `prev_hash` link, then checks that each checkpoint still matches the entry at its `seq`. This detects edits, deletions and reordering anywhere up to the latest checkpoint.

Deleting entries after the latest checkpoint is not detectable from the database alone. That window is at most 60 seconds or 100 entries per tenant. Shortening it costs a signature and an external write per interval.

## Release ordering

The release decision is recorded durably before any answer bytes leave the gateway. The order is fixed: output validation, `before_release` authorization, audit append of `release_allowed`, then the response. If the append raises `AuditSinkError` or does not return, the client gets 503 and neither the answer nor the citations.

## Acceptance tests

`tests/contract/test_c5_audit.py`

- Concurrent appenders in one tenant, one of which rolls back after taking the head, then resume. Verification finds one chain with no gaps and no forks.
- Each tampering action (edit, delete, reorder) is detected.
- Deleting the tail up to and including a checkpointed entry is detected.
- The audit sink fails immediately before response release; answer and citations are withheld.
- No audit row for a request contains its prompt or record text.
