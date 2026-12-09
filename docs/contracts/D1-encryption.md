# D1: Envelope encryption and key handling

## What is stored, and in what form

| Data | Stored as | Where it is decrypted | Who can read the plaintext |
|---|---|---|---|
| Source document text | AES-256-GCM ciphertext under the document's data key (DEK) | Gateway memory, during ingestion only | Ingestion code path |
| Document title | AES-256-GCM ciphertext under the same DEK | Gateway memory | Gateway, for authorized users only |
| Chunk text | AES-256-GCM ciphertext under the same DEK. AAD binds `tenant`, `document_id`, `revision` and `chunk_id`, so a ciphertext copied to another row fails to decrypt | Gateway memory, only for chunks returned by the ACL-filtered query | Gateway, for authorized users only |
| Embeddings | Plaintext `vector(384)` | Not encrypted; pgvector needs the values to index them | Database and gateway roles |
| Metadata (ids, tenant, classification, revision, timestamps) | Plaintext | | Database and gateway roles |
| Data keys | Wrapped by the active key encryption key (KEK), stored as `documents.dek_wrapped` with `documents.kek_version` | Inside the HSM; the unwrapped DEK lives in gateway memory for one call | Gateway |
| KEKs | SoftHSM token objects, `CKA_SENSITIVE=true`, `CKA_EXTRACTABLE=false` | Never leave the token | Nobody |
| Audit digest keys | SoftHSM generic secret per tenant, non-extractable | HMAC runs inside the token | Nobody |
| Audit and checkpoint signing keys | Ed25519 keys in the token, non-extractable | Signing runs inside the token | Nobody |
| Temporary ingestion files | None. Ingestion works in memory. The container `/tmp` is a tmpfs so a library that spills to disk still writes no plaintext to persistent storage | | |
| Audit records | Ids, decision, rule id and HMAC digests (C5) | | Database roles; meaningless without the digest key |
| Logs | No record text, prompt text, answer text, key material or PINs | | Operators |
| Model input capture | Test configuration only, in memory | | Tests |

Embeddings are the one representation of record content stored in plaintext. Embedding inversion can recover approximate text from a vector, so the `chunks` table gets the same database access controls as ciphertext would need, and the threat model lists it as an accepted risk.

When the local Ollama model is used, the prompt crosses a loopback connection in plaintext. Ollama runs with debug logging off so it does not log prompts.

## SoftHSM token and PINs

- `infra/softhsm/` initializes the token once, in a one-shot container, into a dedicated volume: `softhsm2-util --init-token --free --label gateway`. The token directory is never in the image or the repository.
- The SO PIN and user PIN are random 32-byte hex values generated into Docker secret files (`secrets/hsm_so_pin`, `secrets/hsm_user_pin`, ignored by Git). The gateway reads the user PIN from `/run/secrets/hsm_user_pin` at startup and holds it only in the PKCS#11 session login.
- PINs are never put in environment variables (they show up in `docker inspect` and `/proc/*/environ`), never passed on the gateway's command line, never logged and never included in an exception message. A log filter drops any record containing either PIN as a second line of defence.
- `softhsm2-util` takes the PINs as arguments during initialization. That exposure is limited to the one-shot init container's own process namespace for the seconds it runs.

## Key versions

`key_registry` holds one row per KEK: `version`, `label` (`kek-v<version>`), `status` (`pending`, `active`, `retiring`, `retired`), `created_at`, `retired_at`. Exactly one version is `active`. Each document row records the `kek_version` that wrapped its DEK, and unwrap always uses that version.

## Rotation

Rotation re-wraps data keys. It never re-encrypts document or chunk content.

1. Create the next KEK in the token and insert its registry row as `pending`.
2. In one transaction: mark the new version `active` and the old one `retiring`. New wraps now use the new version.
3. In batches of 100 documents: unwrap each DEK with the old version, wrap it with the new one, and update the row with `WHERE kek_version = <old>`. Commit per batch.
4. When no document references the old version, mark it `retired`. Its token object is destroyed after a retention period.

## Recovery from an interrupted rotation

On startup the key service reconciles the registry with the token:

- A token object labelled `kek-v<n>` with no registry row: insert the row as `pending` (step 1 crashed between the token and the database).
- A `pending` row: continue from step 2.
- A `retiring` row: continue step 3 for the documents still on that version, then step 4.

A rotation request that arrives while a version is `pending` or `retiring` resumes that rotation; it does not create another version.

Every document stays readable at every point, because its row names the KEK that wrapped it and that KEK is not destroyed until no row references it. The compare-and-set in step 3 means two rotation workers racing on one row cannot both write.

## Acceptance tests

`tests/contract/test_d1_encryption.py`

- A distinctive synthetic phrase is ingested and queried. It appears in no database table, log, temp directory, token directory or audit file; it appears only in the test-only model input capture.
- Rotation is interrupted halfway and the whole stack restarts without a clean shutdown. After recovery every authorized document is readable, rotation completes, only the new KEK version is in use and neither PIN appears in any log or store.
