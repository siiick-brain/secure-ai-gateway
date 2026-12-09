# C4: Retrieval query plan and performance

## Where the ACL is applied

The tenant predicate and the grant predicate are part of the SQL retrieval query. Chunks are never fetched by similarity first and filtered in Python afterwards. Every row the query returns satisfies:

- `chunks.tenant_id = :tenant`
- `chunks.revision = documents.active_revision`
- an unrevoked grant exists for the document, to the user or to a group the user holds (C3)

The chunks passed to the model are re-verified with the same predicate, by chunk id, at the `before_dispatch` decision point (C1). The prompt builder then refuses any chunk id that is not in the re-verified set. A chunk reaches the model only if it passed both checks.

## Index strategy

pgvector 0.8.0 or later with iterative index scans:

- HNSW index on `chunks.embedding` with `vector_cosine_ops`, `m = 16`, `ef_construction = 64`.
- Per query, inside the retrieval transaction: `SET LOCAL hnsw.ef_search = 100`, `hnsw.iterative_scan = relaxed_order`, `hnsw.max_scan_tuples = 20000`.
- `relaxed_order` can return rows slightly out of distance order, so the outer query re-sorts by distance before `LIMIT`.

Iterative scans keep pulling candidates from the index until enough rows pass the filter. Without them, a filtered HNSW query returns fewer than k rows whenever the user's authorized rows are rare among the nearest neighbours.

A user with few eligible rows can still exhaust `max_scan_tuples` before reaching them. The retriever first counts the user's eligible chunks with an index-only query. When the count is 5,000 or less, it uses exact search instead: a `MATERIALIZED` CTE selects the eligible rows and the outer query orders them by distance. The HNSW index cannot be used on a materialized CTE, so this path is exact by construction. The 5,000 threshold is a starting value. The benchmark below checks that exact search at that size stays inside the latency budget, and the threshold moves by contract commit if it does not.

The exact path narrows the query. Neither path ever drops the ACL predicate.

We do not promise a physical execution order. The planner may apply the filter after the index scan, and approximate indexes can filter late. The contract is about which rows come back and how fast, not the plan shape. Tests check results and timings, not `EXPLAIN` output.

Rejected: a partial HNSW index per ACL bucket. Grants are per document and per principal and change at runtime, so the number of buckets grows with users and groups and every grant change would need DDL.

## Benchmark fixture

- 100,000 chunks: 10,000 synthetic documents of 10 chunks each. Tenant `t1` holds 90,000 chunks and tenant `t2` 10,000.
- 384-dimension fake embeddings, deterministic from a hash of the chunk text, unit length. Fixed seed.
- ACL selectivity levels, as eligible chunks for the benchmark user in `t1`: 0, 3, 100, 1,000, 10,000 and 50,000.
- Query distribution, 500 queries per level, fixed seed:
  - 60%: the embedding of a chunk the user may read plus Gaussian noise (sigma 0.05), renormalized.
  - 30%: the same, built from a chunk the user may not read. These are adversarial near-matches.
  - 10%: random unit vectors.
- k = 5.

## Quality and latency budget

| Metric | Budget |
|---|---|
| recall@5 against exact search over the user's authorized rows, per level | at least 0.95 |
| Retrieval SQL latency p50, per level | at most 50 ms |
| Retrieval SQL latency p95, per level | at most 150 ms |
| Rows returned that fail the tenant or grant predicate | 0 |

Latency covers the retrieval transaction from submit to last row. It excludes embedding the query and the HTTP layer. Recall and latency are measured in separate passes so the exact-search reference does not share cache state with the timed run.

Hardware: GitHub-hosted `ubuntu-24.04` standard runner (4 vCPU, 16 GB RAM). PostgreSQL 17 with pgvector in Docker, `shared_buffers = 1GB`, otherwise defaults. One untimed warm-up pass over the query set precedes the timed pass.

## Acceptance tests

`tests/contract/test_c4_retrieval_plan.py`

- A forbidden chunk is the closest semantic match. For users with zero, three and many eligible chunks, the captured model input contains no forbidden text and the response names no forbidden document.
- recall@5 against exact authorized search meets the budget at every selectivity level.
- p50 and p95 latency meet the budget at every selectivity level, reported separately from recall.
