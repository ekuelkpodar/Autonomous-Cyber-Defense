# Performance baseline

Last measured on 2026-12-07 (graph projection in Neo4j), with `scripts/perf_baseline.py` (`make perf`). These are measurements of
one run on one small machine, not guarantees and not a load test.

## Setup

- 4 vCPU Linux container, Python 3.13, PostgreSQL 16 on the same host with default settings, Neo4j 5.26
  Community in Docker on the same host with a 512 MB heap.
- One generated synthetic tenant: 10,000 assets, 100 services with dependencies, 11,000 software
  components, 100,000 normalized events. 504 findings, 601 alerts, about 23,000 graph nodes and
  25,000 edges resulted.
- Every request goes through the real API stack (in-process ASGI client: routing, auth, RLS session,
  middleware) and the real outbox worker. There is **no network hop and no concurrency**: one client,
  one request at a time, so these numbers say nothing about throughput under parallel load.
- Read latency: 200 sequential samples per endpoint after one warm-up request.

## Read latency

| Request | p50 (ms) | p95 (ms) | max (ms) |
|---|---|---|---|
| `GET /overview` | 75 | 106 | 118 |
| `GET /assets` (first page) | 19 | 25 | 37 |
| `GET /assets?q=` | 27 | 42 | 48 |
| `GET /events` (first page) | 10 | 14 | 16 |
| `GET /events?q=` (full-text) | 44 | 61 | 71 |
| `GET /alerts` | 24 | 30 | 41 |
| `GET /findings` | 16 | 28 | 32 |
| `GET /risk/assessments` | 16 | 21 | 27 |
| `GET /graph/neighborhood` asset with alert, 2 hops (Neo4j) | 30 | 37 | 64 |
| `GET /graph/neighborhood` asset with finding, 3 hops (Neo4j) | 30 | 42 | 50 |
| `GET /graph/neighborhood` service, 5 hops, limit 500 (Neo4j) | 81 | 102 | 280 |

Graph queries are about 40% slower than they were on PostgreSQL tables (p95 27 / 27 / 70 ms the day
before): each hop is a separate Bolt round trip to another process. The first Neo4j version of the hop
query scanned every relationship of the tenant and measured p95 258 / 255 / 331 ms; anchoring it on the
indexed start nodes gave the numbers above.

The specification's targets are p95 under 500 ms for ordinary reads and under 2 s for bounded graph
queries. Every measured request is inside its target **in this single-client setup**.

## Write path

| Step | First delivery (PostgreSQL graph) | Optimised (PostgreSQL graph) | Now (Neo4j graph) |
|---|---|---|---|
| Import 10,000 assets + 11,000 components (6 requests) | 25.3 s | 19.1 s | 18.0 s |
| Worker: detection, risk and graph after the inventory import | 36.7 s | 5.9 s | 9.4 s |
| Import 100,000 events (20 requests of 5,000) | 127.9 s (780 events/s) | 13.9 s (7,200 events/s) | 12.3 s (8,200 events/s) |
| Worker: detection and graph after the event imports | 41.5 s | 10.6 s | 9.5 s |
| Worker after changing a single asset | 16.9 s | 3.0 s | 2.9 s |

What changed between the first two columns: advisories are indexed by product before matching; events
are imported with one asset lookup and one batched insert per request; the projection writes only rows
that differ. The third column adds the move to Neo4j and the sliding-window burst rule. The first full
projection of a tenant is slower in Neo4j (9.4 s against 5.9 s); later reconciliations are not.

Each column is one run of the same script. The first run shared the machine with other work, so treat
the ratios as approximate.

## What this does not show

- Concurrent users, multiple tenants competing, or a worker running beside API traffic.
- Larger datasets. Three steps still scale with tenant size rather than with the size of the change:
  the projection reads the whole desired graph to compute the difference (the remaining 3 s per
  change), finding matching re-reads every component, and risk recomputation visits every open finding.
- The full NVD. Matching was measured with 3 synthetic advisories; the product index should keep it
  proportional to the number of matching products, but that was not measured with a large advisory set.
- Disk-bound behaviour: the dataset fits in memory.

## Reproduce

```bash
createdb -O acip_owner acip_perf          # a scratch database; Neo4j must be running (make neo4j)
export ACIP_DATABASE_URL=postgresql+psycopg://acip_app:acip_app_dev@localhost:5432/acip_perf
export ACIP_DATABASE_ADMIN_URL=postgresql+psycopg://acip_owner:acip_owner_dev@localhost:5432/acip_perf
.venv/bin/python -m alembic upgrade head && make perf
```
