# Architecture

The gateway is a FastAPI application. Every worker process is stateless: identity, grants, revocations, audit history, key versions and rate limit counters live in PostgreSQL, so any worker can serve any request and a change committed by one worker is seen by the next request on every other worker.

## Components

| Component | Code | Role |
|---|---|---|
| HTTP layer | `app/main.py` | Request id, rate limits, token check, fixed error bodies |
| Identity | `app/auth/` | JWT validation against Keycloak, revocation lookups, SCIM, deprovisioning |
| Retrieval | `app/rag/` | Ingestion, encrypted chunks, ACL-filtered vector search, grant rechecks |
| Agent | `app/agent/`, `app/guards/` | The request flow below, injection classifier, output validation |
| Crypto | `app/crypto/` | Envelope encryption; data keys wrapped by a KEK in the HSM |
| Audit | `app/audit/` | Signed, hash-chained, append-only decision log |
| Contracts | `app/contracts/` | The only types that cross component boundaries |

## Request flow

```mermaid
flowchart TD
    A[POST /v1/query] --> B{Rate limit per address}
    B -- over --> R429[429 rate_limited]
    B -- store down --> R503[503 unavailable]
    B -- ok --> C{Token valid and not revoked}
    C -- no --> R401[401 unauthorized]
    C -- ok --> D{Rate limit per tenant user}
    D -- over --> R429
    D -- ok --> E[Classify question]
    E -- injection --> W[Withhold]
    E -- ok --> F[Retrieve with ACL in SQL]
    F -- denied or policy failure --> W
    F -- ok --> G{Authorize before dispatch}
    G -- revoked --> W
    G -- allow --> H[Generate with the model]
    H --> I[Validate output and citations]
    I -- invalid --> W
    I -- ok --> J{Authorize before release}
    J -- revoked --> W
    J -- allow --> K[Write audit entry durably]
    K -- sink failure --> W
    K -- committed --> L[Release answer]
    W --> M[Audit the cause and return a fixed refusal]
```

1. **Rate limit by address.** Before the token is read, the socket peer address is counted in a fixed window in PostgreSQL. This bounds token guessing and floods of bad tokens without a JWKS lookup for each. Over the limit returns 429 with `Retry-After`. If the counter store is unreachable the request is refused with 503.
2. **Authenticate.** The bearer token is validated against the realm JWKS (RS256, issuer, audience, expiry). The resulting `UserContext` is checked against the shared revocations table. Only the `UserContext` travels further; no component sees the raw token or claims.
3. **Rate limit by user.** The tenant and IdP subject are counted the same way, so one user cannot spend the whole address budget of a shared egress.
4. **Classify.** The question is scored by the injection classifier. A flagged question is refused and audited.
5. **Retrieve with the ACL in SQL.** The vector search joins live grants for the user and their groups inside the same query, so a record the caller cannot read is never fetched, decrypted or ranked. A confirmed lack of access and a store error both return `not_available`; only the audit entry tells them apart.
6. **Authorize before dispatch.** Revocation and the grants of every source document are rechecked. Anything other than allow ends the request before the prompt leaves the gateway.
7. **Generate.** The model receives the system prompt and the retrieved chunks wrapped as untrusted records. It has no tools.
8. **Validate output.** Every citation must name a chunk that was supplied, and tool calls are dropped and audited.
9. **Authorize before release.** The same recheck runs again, so a grant revoked during generation withholds the answer.
10. **Durable audit.** The release decision is appended to the per-tenant hash chain and signed. It holds keyed digests of the question, prompt, answer and chunk set, never their text. If the append does not commit, the answer is withheld.
11. **Release.** Only now does the answer leave. Nothing is streamed before this point.

Every refusal uses the same `ErrorResponse` body, `{"error": ..., "request_id": ...}`, and the request id is minted by the gateway, never taken from the client.

## Deployment

`docker/Dockerfile` builds one image used for the gateway, the checkpointer and the integration suite. The container runs `python -m app.main` as uid 10001. Before uvicorn starts its workers, that entry point builds every component the gateway needs and exits if any of them fails:

- the key provider and audit signer named by `GATEWAY_KEY_PROVIDER` and `GATEWAY_AUDIT_SIGNER`, which must be factories under `app.` (the Compose defaults are the SoftHSM ones in `app/production.py`; there is no in-memory fallback);
- the chat model chosen by `MODEL_BACKEND` (`fake` by default, or `ollama`);
- the injection classifier at `INJECTION_CLASSIFIER_PATH`, which must match the SHA-256 in `INJECTION_CLASSIFIER_SHA256`.

On first start the key provider registers `kek-v1`, and on every start it registers any KEK a crashed rotation left in the token. Each worker also serves the SCIM endpoints under `/scim/v2` and runs the Keycloak logout retry loop in a background thread.

The app profile starts four services in order. `softhsm-init` creates the token. `migrate` upgrades the schema as the table owner and enables login for `gateway_app` and `gateway_checkpointer`, which own no tables. The gateway then connects as `gateway_app`, which may append to `audit_log` but not change it and may read `audit_checkpoint` but not write it. The checkpointer, under the `crypto` profile, connects as `gateway_checkpointer` and is the only service that mounts the checkpoint volume.

The `gateway` Compose service is behind the `app` profile. It runs with a read-only root filesystem, `no-new-privileges`, all Linux capabilities dropped and its port published on loopback only. Database and IdP credentials arrive as Docker secrets under `/run/secrets`, never as environment variables.
