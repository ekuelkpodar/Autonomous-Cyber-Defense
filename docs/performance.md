# Performance baseline

Measured once, on 2026-12-06, with `scripts/perf_baseline.py` (`make perf`). These are measurements of
one run on one small machine, not guarantees and not a load test.

## Setup

- 4 vCPU Linux container, Python 3.13, PostgreSQL 16 on the same host with default settings.
- One generated synthetic tenant: 10,000 assets, 100 services with dependencies, 11,000 software
  components, 100,000 normalized events. 504 findings, 613 alerts, about 23,000 graph nodes and
  25,000 edges resulted.
- Every request goes through the real API stack (in-process ASGI client: routing, auth, RLS session,
  middleware) and the real outbox worker. There is **no network hop and no concurrency**: one client,
  one request at a time, so these numbers say nothing about throughput under parallel load.
- Read latency: 200 sequential samples per endpoint after one warm-up request.

## Read latency

| Request | p50 (ms) | p95 (ms) | max (ms) |
|---|---|---|---|
| `GET /overview` | 88 | 117 | 133 |
| `GET /assets` (first page) | 24 | 31 | 39 |
| `GET /assets?q=` | 43 | 56 | 70 |
| `GET /events` (first page) | 14 | 17 | 29 |
| `GET /events?q=` (full-text) | 46 | 57 | 98 |
| `GET /alerts` | 27 | 34 | 43 |
| `GET /findings` | 21 | 29 | 38 |
| `GET /risk/assessments` | 25 | 30 | 35 |
| `GET /graph/neighborhood` asset with alert, 2 hops | 21 | 27 | 35 |
| `GET /graph/neighborhood` asset with finding, 3 hops | 21 | 27 | 38 |
| `GET /graph/neighborhood` service, 5 hops, limit 500 | 57 | 70 | 156 |

The specification's targets are p95 under 500 ms for ordinary reads and under 2 s for bounded graph
queries. Every measured request is inside its target **in this single-client setup**.

## Write path

| Step | Before | After | What changed |
|---|---|---|---|
| Import 10,000 assets + 11,000 components (6 requests) | 25.3 s | 19.1 s | Advisories indexed by product before matching |
| Worker: detection, risk and graph after the inventory import | 36.7 s | 5.9 s | Projection writes only rows that differ, in one batch |
| Import 100,000 events (20 requests of 5,000) | 127.9 s (780 events/s) | 13.9 s (7,200 events/s) | One asset lookup and one batched insert per request instead of two statements per event |
| Worker: detection and graph after the event imports | 41.5 s | 10.6 s | As above |
| Worker after changing a single asset | 16.9 s | 3.0 s | As above |

"Before" is the code as first delivered; "after" is the same script on the current code. The "before"
run shared the machine with other work, so treat the ratios as approximate.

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
createdb -O acip_owner acip_perf          # a scratch database
export ACIP_DATABASE_URL=postgresql+psycopg://acip_app:acip_app_dev@localhost:5432/acip_perf
export ACIP_DATABASE_ADMIN_URL=postgresql+psycopg://acip_owner:acip_owner_dev@localhost:5432/acip_perf
.venv/bin/python -m alembic upgrade head && make perf
```
