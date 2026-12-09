# C1: UserContext and revocation

## UserContext

The HTTP layer validates the access token (signature against the Keycloak JWKS, issuer, audience, expiry) and turns its claims into a `UserContext` (type in `app/contracts/identity.py`, construction in `app/auth/`). The object carries `user_id`, `tenant`, `groups` and `roles`. The retriever, the guard and the audit sink accept a `UserContext` and nothing else. No component below the HTTP layer receives the raw JWT or a claims dict.

A token without a `groups` claim is rejected with 401. A missing claim is treated as a broken token rather than as membership in no groups, because the second reading silently changes what the user can see if the IdP mapper breaks.

## What "immediate" deprovisioning means

- Access tokens live 60 seconds (`ACCESS_TOKEN_TTL_SECONDS`).
- Every request passes a FastAPI dependency that checks the revocation store before any other work.
- The revocation store is the `revocations` table in PostgreSQL. All gateway workers read the same table. Nothing is cached in process memory.
- A revoked user is refused on the next request that reaches any worker, even while their access token is still valid.
- A request already in flight is stopped at its next authorization decision point (below).

If the revocation store cannot answer (connection error, timeout), the request fails closed with 503 and the model is not called.

## Deprovisioning order

1. SCIM `PATCH` or `PUT` sets `active=false`. In one local transaction the gateway marks the user inactive and inserts a `revocations` row. This commit is the moment access ends.
2. After the commit, the gateway calls Keycloak to end the user's sessions.
3. If that call fails, a row goes into `logout_retry_queue` and a worker retries with exponential backoff (base 2 seconds, cap 5 minutes). The local revocation stays in force the whole time, so a failed logout delays only session cleanup in Keycloak.

The local commit comes first on purpose. If Keycloak were called first and the local write then failed, the user would keep access through any token minted before the logout.

## Authorization decision points

Each request has two decision points. At each one the gateway rechecks the user's revocation status and every grant for every source document of the request, against the shared store.

| Point | When | Effect of a failed recheck |
|---|---|---|
| `before_dispatch` | After retrieval, immediately before chunks are placed in the model prompt | Model is not called |
| `before_release` | After the buffered answer passes output validation, before the audit write and release | Answer and citations are withheld |

A recheck returns `ALLOW`, `USER_REVOKED`, `GRANT_REVOKED` or `UNKNOWN` (store unreachable). Anything but `ALLOW` stops the request with the same client response. The audit rule id names the result, for example `authz_before_release.grant_revoked`.

## Acceptance tests

`tests/contract/test_c1_revocation.py`. Worker B serves a request for Alice. The request is paused at a decision point while worker A deprovisions Alice, then resumed.

- Paused before dispatch: the document text never appears in the captured model input.
- Paused during generation: answer and citations are withheld and the last audit decision is `release_withheld`.
- Paused during output validation: answer and citations are withheld.
- Each of the three runs again with a failed Keycloak logout and a still-valid access token.
- A deprovisioned user presenting a still-valid token is refused on the next request.
- With the revocation store down, the request fails closed and the model is not called.
