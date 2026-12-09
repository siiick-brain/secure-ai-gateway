# secure-ai-gateway

A retrieval-augmented question answering gateway for a healthcare-style setting. Users sign in through Keycloak and ask questions about patient records. The gateway answers only from records the caller is authorized to read, and it keeps that promise when permissions change mid-request, when a dependency fails and when two workers act on the same data at once.

## Data

All patient data in this repository is synthetic. It comes from a local generator or from Synthea. No real patient data is stored, committed or used in tests, and none should ever be added.

## Status

The security contracts are defined in `docs/contracts/` and each one has an acceptance test listed in `docs/contract-tests.md`. Those tests fail until the implementation lands.

## Quickstart

Requires Docker with Compose v2 and Python 3.12 on the host (only for the secrets script).

```sh
python scripts/dev_secrets.py        # random local secrets into secrets/, ignored by Git
docker compose --profile test build tests
docker compose up --wait             # PostgreSQL with pgvector, Keycloak
docker compose --profile test run --rm --entrypoint alembic tests upgrade head
docker compose --profile test run --rm --entrypoint python tests scripts/demo.py
```

The demo seeds two synthetic records in one tenant. Bob's question is closest to a record only Alice may read; the output shows that only the shared record reaches the model. It then pauses a second request mid-generation while another worker revokes Bob's grant, and prints the withheld answer and the audit trail for that request.

Run the test suite and the contract gate the same way:

```sh
docker compose --profile test run --rm tests -m "not contract"
docker compose --profile test run --rm --entrypoint python tests scripts/contract_gate.py
```

The gateway service itself is behind the `app` profile. It will not start until `GATEWAY_KEY_PROVIDER` and `GATEWAY_AUDIT_SIGNER` name the HSM-backed key provider and audit signer; see `docs/architecture.md`.

Further reading: `docs/architecture.md` for the request flow, `SECURITY.md` for the threat model and reporting, `docs/supply-chain.md` for pinning and scanning.

## Development

Requires Python 3.12 and Docker.

```sh
python -m venv .venv
. .venv/bin/activate
pip install --require-hashes -r requirements.lock
pip install --no-deps -e .
ruff check . && mypy && pytest
```

Tests and CI use a deterministic fake model and fake embeddings. They make no calls to hosted model APIs and need no API keys.
