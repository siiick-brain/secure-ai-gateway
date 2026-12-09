# secure-ai-gateway

A retrieval-augmented question answering gateway for a healthcare-style setting. Users sign in through Keycloak and ask questions about patient records. The gateway answers only from records the caller is authorized to read, and it keeps that promise when permissions change mid-request, when a dependency fails and when two workers act on the same data at once.

## Data

All patient data in this repository is synthetic. It comes from a local generator or from Synthea. No real patient data is stored, committed or used in tests, and none should ever be added.

## Status

The security contracts are defined in `docs/contracts/` and each one has an acceptance test listed in `docs/contract-tests.md`. Those tests fail until the implementation lands.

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
