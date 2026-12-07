# Performance baseline

Last measured on 2026-12-07 (graph projection in Neo4j), with `scripts/perf_baseline.py` (`make perf`). These are measurements of
one run on one small machine, not guarantees. The single-client baseline comes first; a concurrent run
(`scripts/load_test.py`, `make load-test`) is in its own section below.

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

The two path queries added later (`/graph/impact`, `/graph/paths`) measured p95 9 ms and 6 ms on this
tenant, called directly without the HTTP layer, one client. The tenant has only 100 services, so this
says little about a large service graph.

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
| Worker after changing a single asset | 16.9 s | 3.0 s | 2.9 s (2.3 to 2.7 s after scoping, below) |

What changed between the first two columns: advisories are indexed by product before matching; events
are imported with one asset lookup and one batched insert per request; the projection writes only rows
that differ. The third column adds the move to Neo4j and the sliding-window burst rule. The first full
projection of a tenant is slower in Neo4j (9.4 s against 5.9 s); later reconciliations are not.

Each column is one run of the same script. The first run shared the machine with other work, so treat
the ratios as approximate.

## Work proportional to the change

Since 2026-12-07 an inventory import matches findings only for the assets it touched, an SBOM import
only for its asset, and both queue a risk recomputation that names those assets (up to 500; a larger
change falls back to the whole tenant). Closing an alert recomputes one asset. Reference-feed imports
and alias changes still rematch the whole tenant, because they can affect any asset.

Measured on the same 10,000-asset tenant: the worker took 2.3 to 2.7 s after a one-asset change
(2.9 s before). Almost all of what remains is the graph projection, which still reads the whole
desired graph to compute the difference. That is the next thing to change, not something this fixed.

Two things found on the way:

- Deleting a 12,000-asset tenant took more than five minutes because 34 foreign-key columns had no
  index that starts with them. Migration 0009 adds the indexes and a test fails if a new foreign key
  lacks one.
- Re-running the baseline gave 36 to 39 s for the inventory import against the 18.0 s above. Timed in
  isolation, one 2,000-asset batch took between 2 and 9 s depending on when it ran. I attribute the
  spread to background database work on this machine, but did not prove it; the 18.0 s figure should
  be read as a good run, not a typical one.

## Concurrent load

`scripts/load_test.py`, 2026-12-07, same tenant and machine. The API runs as real uvicorn processes
over loopback HTTP, each with the inline worker on. Each client loops over a mix of nine read requests;
2% of requests import 20 events, so detection and projection run beside the traffic. 20 s per level,
no think time. The clients, the API, PostgreSQL and Neo4j share the 4 vCPUs, so the clients take CPU
from the server.

| API processes | Clients | Requests/s | p50 (ms) | p95 (ms) | p99 (ms) | Errors |
|---|---|---|---|---|---|---|
| 1 | 1 | 23 | 24 | 148 | 267 | 0 |
| 1 | 8 | 59 | 84 | 404 | 536 | 0 |
| 1 | 32 | 68 | 372 | 1131 | 1377 | 0 |
| 4 | 1 | 40 | 14 | 113 | 171 | 0 |
| 4 | 8 | 127 | 41 | 214 | 332 | 0 |
| 4 | 32 | 153 | 175 | 460 | 666 | 0 |

Per request at 32 clients, p95: with one process every ordinary read is between 560 and 680 ms,
`GET /overview` 1073 ms and the 2-hop graph query 1462 ms. With four processes ordinary reads are
between 310 and 360 ms, `GET /overview` 789 ms and the graph query 437 ms.

What this says:

- No request failed at any level.
- One API process saturates at about 60 to 70 requests/s; beyond 8 clients more load only adds
  latency. The 500 ms p95 target for ordinary reads holds at 8 clients and is missed at 32.
- Four processes roughly double throughput and hold the target for ordinary reads at 32 clients.
  `GET /overview` misses it (789 ms): it is the most expensive read and the first candidate for work.
- The worker did not keep up with the writes. After the one-process run 52 outbox messages were still
  waiting or in progress and 42 were done; after the four-process run 102 against 140. Each event
  import triggers a projection of a 23,000-node tenant that takes seconds, so the graph and alerts
  lag behind imports under sustained writes until the backlog drains.

## What this does not show

- A realistic deployment: clients on other machines, several tenants competing, longer runs, or
  PostgreSQL and Neo4j on their own hosts. The load test is one tenant for 20 s per level.
- Larger datasets. The projection still scales with tenant size rather than with the size of the
  change, and so do the whole-tenant rematches after a feed import.
- The full NVD. Matching was measured with 3 synthetic advisories; the product index should keep it
  proportional to the number of matching products, but that was not measured with a large advisory set.
- Disk-bound behaviour: the dataset fits in memory.

## Reproduce

```bash
createdb -O acip_owner acip_perf          # a scratch database; Neo4j must be running (make neo4j)
export ACIP_DATABASE_URL=postgresql+psycopg://acip_app:acip_app_dev@localhost:5432/acip_perf
export ACIP_DATABASE_ADMIN_URL=postgresql+psycopg://acip_owner:acip_owner_dev@localhost:5432/acip_perf
.venv/bin/python -m alembic upgrade head && make perf
make load-test                            # same variables; uses the tenant with the most assets
```
