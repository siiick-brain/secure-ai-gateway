# Ownership and delivery order

## Ownership

Work is split into six workstreams. Each path below has exactly one owner. A path not listed belongs to the owner of its closest listed parent. No file is written by two workstreams; a change that needs another workstream's file goes through that owner.

| Path | Owner | Notes |
|---|---|---|
| `app/auth/` | identity | JWT validation, UserContext construction, SCIM, revocation dependency, logout retry worker |
| `infra/keycloak/` | identity | Exported realm |
| `compose.identity.yml` | identity | Keycloak service |
| `tests/auth/` | identity | |
| `app/rag/` | retrieval | Ingestion, chunking, embeddings, Retriever implementation, benchmark |
| `data/` | retrieval | Synthetic record generator and fixtures |
| `compose.retrieval.yml` | retrieval | |
| `tests/rag/` | retrieval | |
| `app/agent/` | agent | LangGraph flow |
| `app/guards/` | agent | Input checks, heuristics, output validation |
| `compose.agent.yml` | agent | Optional Ollama service |
| `tests/agent/`, `tests/guards/` | agent | |
| `app/crypto/` | crypto-audit | Envelope encryption, KeyProvider implementations, rotation |
| `app/audit/` | crypto-audit | Audit sink, checkpointer, verification CLI |
| `infra/softhsm/` | crypto-audit | Token initialization |
| `compose.crypto.yml` | crypto-audit | Checkpointer service and SoftHSM volume |
| `tests/crypto/`, `tests/audit/` | crypto-audit | |
| `eval/` | evaluation | Injection corpus, classifier training, metrics, report generator |
| `tests/security/` | evaluation | Injection, leakage and canary tests |
| `compose.evaluation.yml` | evaluation | |
| `app/contracts/` | platform | Changes only through contract commits on main |
| `app/db/` | platform | SQLAlchemy models |
| `app/schemas/` | platform | Pydantic API schemas |
| `app/main.py` | platform | FastAPI app and wiring between components |
| `migrations/`, `alembic.ini` | platform | All schema changes, requested by other owners |
| `pyproject.toml`, `requirements.lock` | platform | Dependency changes, requested by other owners |
| `compose.yml`, `docker/` | platform | Root Compose includes every `compose.<owner>.yml` |
| `.github/` | platform | Workflows |
| `docs/` | platform | `docs/contracts/`, `docs/contract-tests.md` and `docs/scim-subset.md` change only through contract commits |
| `scripts/` | platform | |
| `tests/contract/`, `tests/e2e/`, `tests/platform/`, `tests/conftest.py`, `tests/test_ownership.py` | platform | Acceptance tests change only through contract commits |
| `README.md`, `SECURITY.md` | platform | |

The platform workstream is the integration owner: migrations, `pyproject.toml`, the root Compose file and the wiring in `app/main.py`.

## Boundaries

- The agent workstream calls retrieval only through `app.contracts.retrieval.Retriever`. It does not import from `app/rag/`.
- Components exchange `UserContext`, `RetrievalOutcome`, `AuditEvent` and the other types in `app/contracts/`. Nothing else crosses a workstream boundary.
- Security contracts and evaluation floors change only through an explicit contract commit on main, never inside a feature branch.

## Delivery order

1. Contracts, schema, migrations and failing acceptance tests (this tag: `contracts-v1`).
2. One end-to-end authorization flow on Keycloak, PostgreSQL with pgvector and the deterministic fake model. For one request id it captures the model input, the response decision and the durable audit event. `tests/contract/test_c8_delivery.py` passes.
3. The six workstreams open in parallel, each on its own branch, after step 2 passes.
4. Integration merges in the order identity, retrieval, crypto-audit, agent, evaluation, platform.
