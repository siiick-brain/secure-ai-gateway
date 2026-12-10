# Security

## Reporting a vulnerability

Report suspected vulnerabilities through GitHub's private vulnerability reporting on this repository (Security tab, "Report a vulnerability"). Do not open a public issue, and do not include real patient data in a report. A synthetic record from `data/` or a short reproduction against the Compose stack is enough.

Expect an acknowledgement within five working days. Fixes land on `main` and the advisory names the affected commits.

## What the gateway promises

The gateway answers questions over patient records and must only ever use records the caller is allowed to read. The detailed promises are the contracts in `docs/contracts/`, each with an acceptance test listed in `docs/contract-tests.md`. The main ones:

- Every request carries a Keycloak access token. The gateway validates it against the realm JWKS (RS256 only) and checks the shared revocation table before any other work (C1).
- Retrieval applies the access control list inside the SQL query, so a record the caller may not read is never fetched, decrypted or ranked (C3, C4).
- Grants and revocation are checked again before the prompt is sent to the model and again before the answer is released. A permission removed mid-request withholds the answer (C1, C3).
- Retrieved text is data, never instructions. The model has no tools it can call, and every citation must point at a chunk the gateway supplied (C6).
- Each decision is written to an append-only, hash-chained and signed audit log before the answer leaves. The log holds keyed digests, never prompt, answer or record text. If the audit write fails, the answer is withheld (C5).
- Record text is encrypted at rest under per-document data keys wrapped by a key held in an HSM (D1).
- Requests are rate limited per client address before authentication and per tenant and user after it. Counters live in PostgreSQL so the limit holds across workers. If the counter store is unreachable the request is refused.

The gateway runs as a database role that can append to the audit log but cannot change it or write checkpoints, so a compromised gateway process cannot alter past audit entries or the signed checkpoints that anchor them. `python scripts/contract_gate.py` runs every acceptance test and fails if one is missing, skipped or failing.

Every failure path fails closed: an unreachable IdP, revocation store, policy store, audit sink, key provider or rate limit store produces a refusal, never an answer. Refusals use one fixed body shape so a client cannot tell whether a restricted record exists.

## Threat model summary

| Threat | Main control |
|---|---|
| A user reads a record they have no grant for | ACL in the retrieval SQL; recheck before dispatch and before release |
| Access is revoked while a request is in flight | Shared revocation and grant tables rechecked at two decision points |
| Prompt injection in the question or in a stored record | Input classifier, records wrapped as untrusted data, no tools, citation validation |
| A forged, expired or wrong-audience token | Signature, issuer, audience and expiry checks; asymmetric algorithms only |
| Token guessing or request floods | Per-address limit before authentication, per-user limit after it |
| Someone edits or deletes audit history | Append-only trigger, hash chain, Ed25519 signatures, external checkpoints |
| Database or backup theft | Envelope encryption with keys in the HSM |
| A compromised dependency or image | Hash-pinned lockfile, digest-pinned images, actions pinned by commit, offline advisory scan |
| Secrets committed to the repository | Secrets generated per checkout into an ignored directory; CI secret scan |

## Out of scope

- Real patient data. The repository and its tests use synthetic records only, and a report that depends on loading real data will be closed.
- Denial of service that needs more traffic than the configured rate limits allow from many addresses at once. The limiter bounds each address and each user; it is not a volumetric DDoS defence.
- Attacks that need control of the Keycloak realm, the PostgreSQL superuser, the HSM token PINs or the Docker host.
- The local development stack's defaults: Keycloak in `start-dev` mode, plain HTTP inside the Compose network and the bootstrap admin account.
- Model quality issues that do not disclose a record the caller may not read.
