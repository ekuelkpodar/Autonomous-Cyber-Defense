# Performance baseline

First measured on 2026-12-07; the latest re-run is the section of 2026-12-28 near the end. Measured then (graph projection in Neo4j), with `scripts/perf_baseline.py` (`make perf`). These are measurements of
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

Measured on the same 10,000-asset tenant: with matching and risk scoped, the worker took 2.3 to 2.7 s
after a one-asset change (2.9 s before), almost all of it the graph projection, which read the whole
desired graph to compute the difference.

The projection is now scoped too. Every node and edge records the asset that owns it (the asset, its
components, findings, alerts and their events) or no owner (services, identities, incidents, plans,
controls, evidence, reference data). A change to known assets reads and compares only what those assets
own; anything else still projects the whole tenant. Measured on the same tenant, called directly:

| Projection | Time |
|---|---|
| Whole tenant, nothing to write (24,252 nodes, 27,240 edges compared) | 2.0 s |
| One changed asset (14 nodes, 25 edges compared, 1 written) | 0.06 to 0.26 s |
| 100 assets, nothing to write | 0.48 s |
| First run after this change (every node and edge rewritten once, to record owners) | 10.2 s |

About 0.05 s of the scoped run is a check that no node of the tenant was written by an older
projection version. A scoped run is only as correct as the caller's claim about what changed;
`GET /graph/reconcile` still compares the whole graph with the source tables.

Later (projection version 3.2) incidents, plans, controls, obligations and evidence became owners of
their own node and of the relationships their rows state, so opening or moving a case, a plan's state
changes, a control's asset scope, an evidence review and an obligation review each project only those
records (plus the assets at the other end). **This was not measured at scale**: the test only shows
that the result equals a whole-tenant projection. Services, identities and their dependencies, and the
import of a control catalogue, still project the whole tenant.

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
| 1 | 1 | 68 | 13 | 28 | 38 | 0 |
| 1 | 8 | 75 | 70 | 362 | 448 | 0 |
| 1 | 32 | 76 | 332 | 1102 | 1329 | 0 |
| 4 | 1 | 69 | 14 | 26 | 33 | 0 |
| 4 | 8 | 216 | 31 | 84 | 114 | 0 |
| 4 | 32 | 206 | 140 | 321 | 451 | 0 |

This is the third run, after two changes that came out of the first two: the graph projection follows
the changed assets, and `GET /overview` no longer counts the events table (below). Earlier runs, same
script and machine, for comparison at 32 clients: 68 and 87 requests/s with one process (p95 1131 and
835 ms), 153 and 157 with four (p95 460 and 583 ms). Three runs show the direction, not a precise gain.

Per request at 32 clients, p95: with one process ordinary reads are between 450 and 530 ms,
`GET /overview` 823 ms and the 2-hop graph query 1438 ms. With four processes ordinary reads are between
230 and 280 ms, `GET /overview` 458 ms and the graph query 435 ms.

`GET /overview` used to count every event of the tenant and scan for the latest ingestion time on each
request: about 55 ms each at 108,000 events, growing with the table, out of about 130 ms in the
database. The count now comes from a per-tenant counter kept by triggers on the events table, and the
latest ingestion time from an index (migration 0011); both take under 1 ms. With one client the
overview went from p50 129 ms to 25 ms. The price is one counter row per tenant that every event
import updates, so two imports for the same tenant wait for each other at that point.

What this says:

- No request failed at any level.
- One API process saturates at about 75 requests/s; beyond 8 clients more load only adds latency, and
  the 500 ms p95 target is missed at 32 clients. One Python process is the limit here, not the database.
- Four processes reach about 210 requests/s, and every request type is inside its target at 32 clients,
  `GET /overview` (458 ms) only just.
- The worker nearly keeps up with the writes. When the runs ended, 32 of 898 outbox messages (one
  process) and 60 of 1,312 (four) were waiting or in progress. Before the projection was scoped it was
  52 of 94 and 102 of 242, because every event import triggered a projection of the whole tenant.

## RDF export and validation

Measured once on 2026-12-08 on the 10,000-asset synthetic tenant (`scripts/rdf_export.py`, one process):

| Step | Result |
|---|---|
| Triples | 479,771 |
| Build the graph from PostgreSQL | 16.0 s |
| N-Triples | 3.6 s, 87.5 MB |
| Turtle | 18.9 s, 30.3 MB |
| SHACL validation | 243.2 s, conforms |
| Peak memory | 1,215 MB |

This is why the API refuses an export above 2,000 records of one kind and validation above 20,000
triples. One run, one machine; no repeat and no concurrent load.

## Background validation and answers from records

**Bounded steps since 2026-12-21 (owner decision D-9).** The job builds the graph once, keeps it as compressed
N-Triples for its own duration and checks it 500 nodes at a time; a step starts no further batch after 60 s and
hands over to the next message, so no transaction lasts as long as the job. Checking by node batches gives the
results of checking the graph whole (a test compares them). Measured on this machine, one run each, on a
1,500-asset tenant (51,004 triples, 4,509 nodes): whole in one call 1.2 s to build and 42.6 s to check; the job
52.7 s in one step with the 60 s budget, and 61.2 s in three steps (34, 21 and 6 s) with a 20 s budget. Each step
after the first reads the kept graph again and the checker copies it per batch, which is the extra time.

**Measured on a 10,000-asset tenant on 2026-12-22, and a defect found and fixed.** New tenant from
`scripts/perf_baseline.py` (489,484 triples, 43,324 nodes), one run each, nothing else running.

| | Time | Steps | Longest step | Result |
|---|---|---|---|---|
| Job as shipped on 2026-12-21 | stopped after 35.7 min at 26,500 of 43,324 nodes (about 58 min projected) | 26 so far | about 80 s | none |
| Whole graph in one call, for comparison | 656 s | 1 | 656 s | conforms |
| The same graph in 500-node batches, after the fix, without storing or reading it | 546 s (87 batches, longest 15.3 s) | n/a | n/a | conforms, same results |
| Job after the fix | 834 s | 13 | 69.4 s | conforms |

- The defect: given a list of nodes, the SHACL library (pyshacl 0.40.2) asks for every target of every shape
  whether it is in that list, and the list is searched from the start each time. Profiled: 77 million comparisons
  for one 500-node batch, about 45 ms per listed node, where checking a node costs about 12 ms. On the 1,500-asset
  tenant this was hidden; at 10,000 assets it made the job about six times slower than checking the graph whole.
- The fix (`packages/semantic/export.py`): the list the library holds is replaced by one that answers membership
  from a set (`_FocusNodes`), and the ontology is added to the graph once per step instead of on a copy for every
  batch. The results are the same: a test compares a stepwise job with the whole check, and the 87 batches above
  gave the whole check's verdict and count. The wrapper relies on one method of the pinned library version; if it
  is missing after an upgrade nothing breaks, the job is only slow again, and a test fails to say so.
- What a step costs now: about 66 s, of which the larger part is reading the kept graph back (the first step, which
  builds instead of reading, checked 2,500 nodes; later ones 1,500 to 5,000). Peak memory of the process: 1,374 MB.
  Every step still holds the whole graph. A longer step budget would mean fewer re-reads; 60 s is my default.
- Not measured: a tenant above 10,000 assets, a graph with violations at this size, two jobs of different
  tenants at once.

The figures below are from before owner decision D-9.

Measured once on 2026-12-08 with `scripts/perf_baseline.py --validate` on a new 10,000-asset, 100,000-event
synthetic tenant (11,000 components, 504 findings, 601 alerts). Other tests were using the same machine and
the same Neo4j during this run, so treat the times as upper estimates, and ignore this run's graph figures.

| Step | Result |
|---|---|
| Background validation job (`semantic.validate`), request to stored verdict | 539 s; 489,484 triples; conforms |
| Peak memory of the process that ran it | 1,206 MB |
| `POST /assistant/answers`, question naming one asset (30 samples) | p50 79 ms, p95 248 ms |
| `POST /assistant/answers`, question of common words (30 samples) | p50 474 ms, p95 511 ms |
| `POST /assistant/answers`, no matching record (30 samples) | p50 437 ms, p95 464 ms |

The validation job is about twice as slow as the one-off validation above, on a slightly larger graph and a
busy machine; which of the two explains it was not separated. It holds one worker and one transaction for
its whole duration. The answer queries scan text without an index: at this size that is under a second, so
no index was added. The cost grows with the number of rows per record kind and has not been measured beyond
this size.

## Beyond 10,000 assets

Measured on 2026-12-09 on a new 40,000-asset, 400,000-event synthetic tenant (44,000 components, 2,001
findings, 2,394 alerts), nothing else running. One run each.

| Step | Result |
|---|---|
| Import inventory / worker afterwards | 99 s / 42 s |
| Import events / worker afterwards | 80 s / 88 s |
| `GET /overview`, `/assets?q=`, `/events?q=` (50 samples) | p50 63 to 70 ms |
| `GET /alerts`, `/findings`, `/risk/assessments` | p50 25 to 49 ms |
| Answer queries before the fix below | about 2,200 ms for common words or no match |
| Answer queries after the changes below (timed on the query path, not over HTTP) | about 100 to 205 ms |

Two things did not hold at this size in the first run. Both were changed the same day and measured again:

- **The graph projection of the whole inventory failed.** One `graph.project` message exceeded Neo4j's
  transaction memory (512 MB heap) on all five attempts and was dead-lettered; the graph held 5,295 nodes
  and the neighbourhood queries returned 404. *Changed:* a difference of more than 5,000 rows is now written
  in transactions of 2,000 rows, additions before removals (ADR 0002, amendment). *Measured again, two runs:*
  no message dead-lettered, 92,817 nodes and 100,838 edges projected, `reconcile` consistent (8 s to
  compare), worker after the inventory import 31 and 34 s, neighbourhood queries p50 20 to 67 ms. Clearing
  that tenant, graph included, took 14 s. The price is that a large write is no longer atomic: while it
  runs a reader can see old and new rows together.
- **Answers scanned every event.** Under row-level security PostgreSQL cannot use the full-text index for a
  word match (the operator is not leakproof, so the tenant filter runs first). The same holds for
  `GET /events?q=`, which stays fast only because it stops at the first page of matches. *Changed:* words
  are matched among the newest 20,000 events, and events of an asset the question names are found across
  all time through an ordinary index. The word match of assets, alerts and findings is bounded the same
  way at the newest 100,000 of each, with indexed lookups by exact identifier and by matched asset; at
  40,000 assets that bound is not reached. *Measured again on the query path (not over HTTP), best of
  three:* about 100 to 110 ms for common words or no match, about 205 ms for a question naming one asset.
  A first version of the 100,000 bound made answers slower (242 to 269 ms p50 over HTTP) because it
  materialised the window and joined findings to advisories by text; both were replaced before commit.

Not measured: any tenant above 40,000 assets, so the 100,000 bound itself has never been reached in a test
of this kind (a unit test shrinks it instead).

Dependency passages, network measures and simulations refuse a network over 5,000 nodes, so they were not
exercised at this size.

## Above 100,000 assets

Measured on 2026-12-09 on a new 120,000-asset, 200,000-event synthetic tenant (132,000 components, 6,062
findings, 6,099 alerts), one run, nothing else running except two short test runs during the import.

| Step | Result |
|---|---|
| Import inventory / worker afterwards | 206 s / 133 s |
| Import events / worker afterwards | 50 s / 15 s |
| Graph projected | 265,569 nodes, 277,898 edges, in batches; no message retried or dead-lettered |
| `GET /graph/reconcile` comparison (paged) | consistent; 34 s; the process peaked at 1.3 GB |
| Neighbourhood queries | p50 32 to 93 ms |
| `GET /overview` | p50 209 ms |
| `GET /alerts`, `/findings`, `/risk/assessments` | p50 59 to 125 ms |
| Answers on the query path, best of three | 170 ms (common words), 312 ms (no match), 429 ms (one asset named) |
| Clearing the tenant, graph included | 37 s |

What this run showed:

- **The batched projection held** at three times the size that failed before batching.
- **Reconcile is slow and memory-heavy at this size.** Reading the graph in pages removed the single large
  result from Neo4j, but what the source tables imply is still built whole in memory, and that is where the
  1.3 GB goes. Not fixed.
- **The 100,000 word window of answers was reached** for assets (154 ms for that source alone). The alert
  and finding sources each took about 95 ms although they held only 6,000 rows, because their join reads
  every asset; PostgreSQL chooses that plan while it is cheaper than one lookup per row. Not changed.
- **List search is bounded per request.** `GET /assets?q=` and `GET /events?q=` now read at most 50,000 rows a
  request and say when they stopped there. Measured on the query path: 75 to 155 ms a request for assets and
  180 to 240 ms for events when nothing matches; a search with no match took 3 requests over 120,000 assets
  and 5 over 200,000 events to reach "no match". Before, one request scanned everything (184 ms and 223 ms
  here, growing with the tenant). With many matches a page took 5 to 13 ms.
- **`GET /overview` grows with the tenant** (52 ms at 40,000 assets, 209 ms here). Not investigated.

## After profiling the slow steps (40,000 assets)

Measured on 2026-12-09 on new 40,000-asset synthetic tenants, one or two runs each, same machine as above.

| Step | Before | After | What changed |
|---|---|---|---|
| Import inventory | 86 and 89 s | 44 and 48 s | The import asked the database for the same service and asset ids again for every row (about 125,000 lookups of 280,000 statements). Ids found or created during one import are now remembered for that import. It still writes one row per statement |
| Worker after a one-asset change | 1.2 to 1.3 s | 0.19 s (query path) | Finding detection after an import re-evaluated every open KEV finding of the tenant. It now reads the findings of the assets the import touched; a change of reference data still evaluates the whole tenant |
| Reconcile, peak memory of the process | 548 MB | 340 MB | The source side is reduced to one hash per node and edge before the comparison. Time unchanged (9 s). The source side is still read whole |
| `GET /overview`, asset figures only (query path) | 67 ms | 33 ms | Three passes over the tenant's assets became one. It still grows with the tenant |

`GET /overview` over HTTP did not show the gain in the one run made afterwards (p50 68 ms against 52 ms
earlier; other steps of that run were slower too), so the improvement is established for the query only.
A run under a profiler is not comparable with the others and is not listed. Nothing here was re-measured at
120,000 assets.

## Batched import, re-measured at 120,000 assets

Measured on 2026-12-09, one run of `scripts/perf_baseline.py --assets 120000 --events 200000` against
the earlier run in "Above 100,000 assets". Row counts are identical in both runs (265,569 graph nodes,
277,898 edges, 6,062 findings, 6,099 alerts).

| Step | Earlier run | This run | What changed |
|---|---|---|---|
| Import inventory | 205.5 s | 50.9 s | Rows are validated, then written in batches of 1,000 with the same statements; ids are resolved with one query per batch. Quarantine reasons and the result for a repeated row are the same whatever the batch size (a test compares batch sizes 2 and 1,000) |
| Worker after a one-asset change | 4.4 s | 0.75 s | Scoped finding detection, from the previous section |
| Reconcile | 34 s, peak 1.3 GB | 30.7 s, peak 379 MB | Each source row is reduced to its hash as it is read, so the full source rows are never held together. The hashes of both sides are still held |
| `GET /overview` | p50 209 ms | p50 149 ms | One pass over assets, from the previous section |

Not improved, and one run each, so differences of this size are not findings: worker after the inventory
import (133 s, then 154 s), event import (50 s, then 56 s), and most read latencies, which were 10 to 30%
higher in this run (`GET /findings` p50 88 then 113 ms; answers for one identifier p50 366 then 431 ms).
Nothing changed in those paths; a second run would be needed to tell noise from a regression.

The asset figures of `GET /overview` are left as one pass over the tenant's assets: 70 to 85 ms at
120,000 assets (query only, three runs), growing in proportion. Keeping them by trigger, as the event
count is, was considered and not done: it would add a statement trigger to every asset write, including
imports, to save that pass. It is the next thing to change if the overview becomes slow for a tenant.

## Second 120,000-asset run, and where the worker's time goes

Measured on 2026-12-09 after a restart of PostgreSQL and Neo4j.

**The second run.** Same command, same code as the run above; row counts identical again.

| Step or request | First run | Second run | Run before these changes |
|---|---|---|---|
| Import inventory | 50.9 s | 82.6 s | 205.5 s |
| Worker after inventory | 154.2 s | 164.6 s | 132.8 s |
| `GET /overview` p50 | 149 ms | 127 ms | 209 ms |
| `GET /findings` p50 | 113 ms | 118 ms | 88 ms |
| `GET /events?q=` p50 | 69 ms | 68 ms | 47 ms |
| `GET /risk/assessments` p50 | 159 ms | 124 ms | 125 ms |
| Answer, one identifier, p50 | 431 ms | 365 ms | 366 ms |

The import time itself varies a great deal between runs: 42.6, 50.9, 71.2 and 82.6 s were all measured
with the same code on this machine (the two others in the profiling runs below). "About four times
faster than 205 s at best, two and a half times at worst" is what the data supports, not one figure.
Risk assessments and answers came back to their earlier level, so the difference in the first run was
noise. `GET /findings` and `GET /events?q=` were about 30 and 20 ms slower in both later runs than in the
one earlier run. No code in those paths changed between them; with one earlier run to compare against,
this is not explained and is not called a regression or noise.

**Where the worker's time went after an inventory import** (each queued message timed, 120,000 assets,
one run): first graph projection 74.3 s, finding detection 24.6 s (6,062 alerts created, each with its
own audit entry), a second whole-tenant projection 35.2 s, risk 3.3 s; 137.4 s in all. Of a full
projection, about 59 s is Neo4j writes (measured separately on a rebuild: 265,569 nodes and 277,899
edges in 419 transactions).

The second projection existed only because detection raised alerts after the first had run, on more
assets than a scoped message carries (500). Two changes removed it: projection messages are handled last
in a claimed batch, and a whole-tenant projection closes the projection messages of the tenant still
waiting when it starts, since it reads after they were queued (a failed run leaves them waiting). After
the change, one run: risk 4.2 s, detection 31.2 s, one projection 78.4 s; 113.8 s in all, the graph
consistent with the source afterwards. Detection was not changed then: it wrote one alert and one audit
entry at a time, on purpose.

**Batched alert writes (owner decision D-11, 2026-12-21).** Finding detection now writes the new alerts of up to 500
findings in one statement and their audit entries in one round trip: still one entry per alert, each chained to the
one before, with the tenant's audit lock taken once per batch. Every entry of a batch carries the time the batch was
written. An alert that exists and changed, or a key that repeats inside a batch, takes the single path. Measured on
this machine, one run each, 2,000 assets with two KEV-listed findings each (4,000 alerts created, 4,000 audit
entries): 12.7 s one at a time, 0.75 s batched. Event detection is unchanged and still writes one alert at a time.

**D-11 and D-12 at 120,000 assets (measured 2026-12-22).** Two new tenants, one after the other in one scratch
database, `scripts/perf_baseline.py --assets 120000 --events 200000`; row counts as in every earlier run (6,062
findings, 6,099 alerts, 265,569 graph nodes, 277,898 edges). In the second run each queued message was timed.

| Worker after the inventory import | Before (2026-12-09, one run) | Now, second run | Now, first run |
|---|---|---|---|
| Finding detection (6,099 alerts, one audit entry each) | 31.2 s | 1.4 s | not timed apart |
| Risk | 4.2 s | 5.1 s | not timed apart |
| Graph projection, whole tenant | 78.4 s | 50.5 s (4 sessions) | not timed apart |
| All | 113.8 s | 57.0 s | 74.6 s |

- Detection is the batched writes of D-11. Afterwards the whole audit chain of each tenant was verified: 6,291
  entries, 6,099 of them for alerts, no break.
- The projection is the several write sessions of D-12. One session was not run again at this size, so the
  78.4 s is the earlier run's figure, not a same-day comparison; the two runs today differ by about 18 s between
  themselves, and the second tenant's graph was written beside the first one's in the same Neo4j.
- Other figures of these runs, for the record: inventory import 38.6 s and 105.4 s (the variation described
  below, not looked into again), event import 46.1 s and 49.7 s, worker after events 17.8 s and 19.4 s, worker
  after a one-asset change 0.66 s and 0.68 s.
- Not measured: more than 4 sessions, a Neo4j on another machine, an import while requests are being served.

**Answer sources.** The alert and finding sources of an answer named each record's asset through a join
that read every asset of the tenant. The asset is now looked up per record, so the work is bounded by
the records read (at most 100,000), not by the inventory. On the 120,000-asset tenant, four runs of the
query each: findings 85 to 99 ms before, 33 to 38 ms after; alerts 92 to 113 ms before, 44 to 76 ms
after. A tenant whose findings fill the window was not measured; there the per-record lookup may be
slower than the join was. The asset source itself (136 to 165 ms) is unchanged.

## List pages, projection settings, the asset word match and import variation

Measured on 2026-12-17 on a new 120,000-asset tenant (a fourth baseline run: import 58.0 s, worker after
inventory 120.5 s, `GET /overview` p50 100 ms).

**List pages, explained and fixed.** `GET /findings` was not slow by accident: its query joined every
asset and every software component of the tenant (120,000 and 132,000 rows) to all findings before
taking the first 51, so it grew with the inventory (query alone: 207 to 210 ms here). `GET /alerts` and
`GET /risk/assessments` had the same shape. The three lists now take their page from their own table
first and join afterwards. Over HTTP, p50 of 15 requests on this tenant:

| Request | Before (baseline runs) | After |
|---|---|---|
| `GET /findings` | 88 to 118 ms | 21 to 22 ms |
| `GET /alerts` | 54 to 79 ms | 20 to 23 ms |
| `GET /risk/assessments` | 94 to 159 ms | 20 to 26 ms |

One behaviour is now defined where it was not: a finding with risk assessments from more than one model
version appears once, with the newest (it would have appeared once per version). Only one model version
exists today.

`GET /events?q=` was not changed. Its plan is the bounded one intended: for the baseline's rare word it
reads about 26,000 of the newest events to find 51 matches (36 to 68 ms for the query). The 20 ms
difference between earlier runs is not explained by the plan; the request costs what the scan costs.

**Projection settings: measured, not changed.** A full rebuild of this tenant's graph (265,569 nodes,
277,899 edges):

| Setting | Project |
|---|---|
| Transactions of 2,000 rows (as shipped) | 69.2 s |
| Transactions of 5,000 rows | 65.3 s |
| Transactions of 10,000 rows | 67.2 s |
| 2,000 rows, a second Neo4j with a 2 GB heap and 2 GB page cache (two runs) | 73.4 s, 65.5 s |

Neither the transaction size nor the heap changes it: about 50 s is Neo4j's cost per written row (nodes
25 to 27 s, edges 21 to 25 s in every run), the rest is reading and hashing the source. The local
container runs with the image's default of a 512 MB heap and a 512 MB page cache (read from its
configuration).

**Asset word match of an answer: measured, not changed.** The query takes 120 to 300 ms on this tenant.
About 125 ms is the word match itself over the newest 100,000 assets; the rest is the sort that picks
those 100,000, which spills to disk (13 MB). A variant that found the window by its boundary row instead
of sorting was tried and rejected: PostgreSQL then applied the word match to every asset of the tenant,
which removes the bound the window exists for.

**Import variation: explained.** Two imports of 120,000 assets run one after the other took 37.0 s and
57.3 s. Each is 60 requests of 2,000 assets; the median request took 0.53 s and 0.65 s, and the slow run
had a block of sixteen requests at 1.3 to 2.4 s. In that run PostgreSQL made a checkpoint requested by
write-ahead-log volume (none in the fast run) and ran 14 autovacuum or autoanalyze passes (6 in the fast
run). The variation is PostgreSQL's background work on a default configuration (`max_wal_size` 1 GB,
`shared_buffers` 128 MB), not the import code. No setting was changed: that is a deployment decision.

## The remaining lists, node search, and two experiments not adopted

Measured on 2026-12-17 on a new 120,000-asset tenant (265,325 graph nodes), p50 of 7 requests over HTTP.

**Every list and summary endpoint was timed.** Twenty of them answer in 7 to 18 ms, including
`GET /assets` (12 ms; its three per-row subqueries run for one page only). `GET /semantic/summary` and
`GET /network/analysis` refuse a tenant of this size by design (413). The audit endpoints were not timed:
the generated tenant has no auditor. Three stood out:

| Request | Time | What it is |
|---|---|---|
| `GET /graph/nodes` with a label | 239 to 321 ms | Fixed, below |
| `GET /product-aliases/suggestions` | 87 ms | Reads the tenant's distinct products; not changed |
| `GET /services` | 59 ms | Returns all 1,200 services and their dependencies in one response; not changed |

**Node search by label, fixed.** The search template tested the label with "is null or equals", so Neo4j
read every node of the tenant to list the nodes of one kind. A second template names the label in the
pattern and uses the existing (tenant, label) index:

| Request | Before | After |
|---|---|---|
| `GET /graph/nodes?label=BusinessService&limit=200` (the console's service list) | 239 ms | 19 ms |
| `GET /graph/nodes?label=Alert` | 245 ms | 22 ms |
| `GET /graph/nodes?label=Asset&limit=200` (the console's start-node list) | 318 ms | 117 ms |
| `GET /graph/nodes` without a label | 457 ms | 399 ms (unchanged; the console never asks this) |

The asset list still sorts 120,000 nodes by name to return the first 200.

**Experiment: parallel graph writes. Not adopted; decision D-12.** A full rebuild with one write session
took 66.9 s (nodes 28.2 s, edges 23.3 s) and with four sessions 45.5 s (nodes 14.1 s, edges 15.5 s).
The graph was consistent with the source after both. With four sessions Neo4j reported lock waits
between sessions, which the driver retried. It would change the write order that ADR 0002 describes, so
it was recorded as an open decision.

**Adopted on 2026-12-21 (D-12).** The shipped code writes the additions of a large difference over four sessions
by default (`ACIP_GRAPH_WRITE_SESSIONS`), nodes before edges, removals last in one session. Measured on this
machine on a 20,000-asset tenant (80,002 nodes and 100,000 edges in 132 transactions, a full rebuild including
reading and comparing, two runs each, alternating): 24.9 s and 21.0 s with one session, 15.1 s and 14.0 s with
four. The graph was consistent with the source after every run and no batch needed the second pass. The
120,000-asset tenant was not measured again with the shipped code.

**Experiment: a stored lower-case search column on assets. Not adopted.** On the scratch database the
asset word match of an answer took 112 to 147 ms as shipped and 74 to 87 ms against a stored generated
column (four runs each). That is about 50 ms off a request of 100 to 400 ms, for a second copy of five
text fields on every asset and a table rewrite in a migration. The column was removed again.

## The audit endpoints

Measured on 2026-12-18. The baseline script now creates an auditor and times both endpoints. On a new
120,000-asset tenant with 6,201 audit entries, p50 of 20 requests: `GET /audit` (first page) 10.8 ms,
`GET /audit/verify` 96.7 ms (p95 205 ms).

Verification rehashes every entry, so its time grows with the log. The log of that scratch tenant was
then filled to 200,000 synthetic entries and the check timed in process, one run each:

| Entries checked | Time |
|---|---|
| 10,000 | 0.16 s |
| 20,000 | 0.28 s |
| 50,000 | 0.71 s |
| 200,000 (whole log) | 2.92 s |

Before this change the whole log was also loaded into memory at once. Now entries are read in batches of
5,000 (peak 14 MB at 200,000 entries, measured with the tracer on), and one request checks at most
50,000 entries. With more, the reply is `ok: null`, `complete: false` and `next_after_seq`; the next
request continues from that entry and must chain to its stored hash, so the requests together check
every link. A partial check is never reported as verified; the console follows the continuation and
says "not verified yet" until the end. Scripts (`restore_drill.py`, anchors) still check the whole log
in one call.

**The anchor check, bounded the same way.** `GET /audit/anchors` rehashed the whole chain and read every
entry's sequence and hash into the API process. Now the database numbers the entries and returns only
the anchored ones, and the chain part of the request is bounded by the same 50,000-entry window. On a
synthetic log of 200,000 entries with 20 anchors, in process, two runs each: 0.88 and 0.93 s with the
window, 2.91 and 2.99 s checking the whole chain (which `scripts/audit_anchor.py verify` still does).
When the log is longer than the window and nothing is wrong, the reply is `ok: null`: the anchors match,
the chain was not rehashed to the end in this request, and that is not a pass. A problem is reported
whatever the window left unchecked.

## Re-run after the AI governance work (2026-12-20)

One run of `make perf` on a new scratch database at migration 0027, same machine class and dataset size
(10,000 assets, 100,000 events), after the AI governance tables, routes and console views were added.
None of the AI routes is in this baseline; their latency is in docs/ai-governance.md.

| Step or request | This run |
|---|---|
| Inventory import / worker afterwards | 2.8 s / 9.8 s |
| Event import (100,000) / worker afterwards | 20.6 s (about 4,850 events per second) / 10.5 s |
| Worker after one asset change | 0.13 s |
| `GET /overview` p95 | 38 ms |
| `GET /assets` page 1 / with `q=` p95 | 22 ms / 33 ms |
| `GET /events` page 1 / with `q=` p95 | 16 ms / 71 ms |
| `GET /alerts`, `GET /findings`, `GET /risk/assessments` p95 | 22 ms, 20 ms, 22 ms |
| Graph neighborhood, 2 hops / 3 hops / service 5 hops limit 500, p95 | 41 ms / 41 ms / 121 ms |
| `GET /audit` page 1 / `GET /audit/verify` p95 | 21 ms / 31 ms |
| Assistant answer: one identifier / common word / no match, p95 | 155 ms / 100 ms / 101 ms |

Read against the earlier sections, nothing here is slower in a way one run can establish: the differences are
within what separate runs on this machine have shown before. It is one run, single client, and says nothing
about concurrent load.

### Concurrent load, repeated the same day

`make load-test` on the same scratch database (one tenant, 20 s per step, the same request mix as the section
"Concurrent load" above). No request failed.

| Server processes | Clients | Requests per second | p95 |
|---|---|---|---|
| 1 | 1 / 8 / 32 | 46.5 / 56.9 / 56.4 | 50 ms / 428 ms / 1,408 ms |
| 1 (second run) | 1 / 8 / 32 | 45.6 / 53.1 / 56.1 | not kept |
| 4 | 1 / 8 / 32 | 48.4 / 162.7 / 160.6 | 50 ms / 106 ms / 379 ms |

This is about a quarter below the figures of 2026-12-07 (68 / 75 / 76 with one process, 69 / 216 / 206 with four).
To see whether the AI governance work caused that, the code from the commit before that work and today's code were
run in turn against the same database on this machine, single client: 35.2 and 36.0 requests per second for the
old code, 35.1 and 37.8 for the new, with the same median per request. So the two measure the same here, and the
AI work added no cost to these requests. What the comparison does not explain is the gap to 7 December: the machine
is not the same (another kernel build), and the database then held a different history. No cause was established
beyond that, and the earlier figures were not reproduced.

## Re-run at migration 0034 (2026-12-28)

Two runs of `make perf` on a new scratch database, same machine class and dataset size (10,000 assets, 100,000
events), after the destination rule, the batched graph writes over several sessions (D-12), the machine credentials
and the wider AI graph. None of the AI routes is in this baseline.

| Step or request | First run | Second run |
|---|---|---|
| Inventory import / worker afterwards | 2.6 s / see below | 2.6 s / 5.3 s |
| Event import (100,000) / worker afterwards | 19.2 s (about 5,200 events per second) / see below | 26.3 s (about 3,800 per second) / 10.6 s |
| Worker after one asset change | 0.9 s | 0.37 s |
| `GET /overview` p95 | 34 ms | 54 ms |
| `GET /assets` page 1 / with `q=` p95 | 17 ms / 29 ms | 14 ms / 23 ms |
| `GET /events` page 1 / with `q=` p95 | 13 ms / 59 ms | 15 ms / 59 ms |
| `GET /alerts`, `GET /findings`, `GET /risk/assessments` p95 | 17 ms, 16 ms, 20 ms | 18 ms, 15 ms, 18 ms |
| Graph neighborhood, 2 hops / 3 hops / service 5 hops limit 500, p95 | 48 ms / 42 ms / 96 ms | 31 ms / 30 ms / 84 ms |
| `GET /audit` page 1 / `GET /audit/verify` p95 | 17 ms / 23 ms | 15 ms / 21 ms |
| Assistant answer: one identifier / common word / no match, p95 | 122 ms / 83 ms / 84 ms | 107 ms / 77 ms / 83 ms |

- The first run's worker times are not comparable. Neo4j had been started seconds before, and two projection
  messages were refused at the first attempt (`ServiceUnavailable`). The worker put them back with its backoff, as
  designed, so the first drain ended after 0.4 s and the projection ran after the event import (19.5 s there). Both
  succeeded at the second attempt; nothing was dead-lettered and the row counts match every earlier run. Three shorter
  runs and the second full run had no refused message.
- Every run logged two lock waits between graph write sessions, which the driver retried. That is the behaviour
  described for D-12 above.
- Against the run of 2026-12-20: the worker after the inventory import is faster (5.3 s against 9.8 s; 5.3 to 7.1 s
  in four runs), which is the graph write over several sessions. The worker after one asset change was 0.19 to 0.37 s
  in the runs without a refused message, against 0.13 s then; with this few runs that is not established as a change.
  Looked into the next day: on one 10,000-asset tenant, twelve one-asset changes each, the current code and the code
  from before D-11 and D-12 (commit 2f60009) took the same time, a median of 220 ms against 229 ms for the three
  messages, of which the scoped graph projection is about 190 to 205 ms. So the code did not get slower; the 0.13 s
  of 2026-12-20 was not reproduced with either on this machine. Event import throughput differed by a third between two runs an hour apart, so one run
  cannot rank it. No request is slower in a way two runs can establish.

## AI records at 10,000 agents and 1,000,000 events (2026-12-29)

`scripts/ai_scale_perf.py`, one run per tier on one machine (4 CPUs, PostgreSQL on the same host, a scratch database,
SHADOW, one client, the application called in-process: no network hop, no TLS). Synthetic agents and events. A
measurement, not a capacity statement.

| | 1,000 agents, 100,000 events | 10,000 agents, 1,000,000 events |
|---|---|---|
| Inventory load (500 agents and 500 delegations per request) | 4.3 s | 43.5 s |
| Event intake, batches of 2,000, one client | 3,638 events/s | 2,901 events/s |
| Decision, allowed: p50 / p95 | 19.2 / 22.0 ms | 19.1 / 29.0 ms |
| Decision, denied with an alert: p50 / p95 | 19.8 / 22.4 ms | 20.7 / 24.2 ms |
| `GET /ai/assets?limit=50`: p50 | 15.2 ms | 23.4 ms |
| `GET /ai/runs?limit=50`: p50 | 14.1 ms | 13.5 ms |
| `GET /ai/decisions?outcome=DENY&limit=100`: p50 | 19.3 ms | 18.5 ms |
| `GET /ai/coverage/domains`: p50 | 27.4 ms | 28.5 ms |
| `GET /ai/containment`, `GET /ai/autonomy`: p50 | 11.6, 9.2 ms | 9.2, 8.4 ms |
| Export of one day (median of 3) | 1.2 s | 4.7 s |
| `GET /ai/overview`: p50 / p95, as first measured | 176.5 / 210.3 ms | **1,141 / 2,244 ms** |
| `GET /ai/overview`: p50 / p95, after the change below | 19.3 / 45.7 ms | 44.1 / 69.1 ms |

What the run found and what was changed:

- **The overview grew with the number of events.** Collector coverage grouped every stored AI event by source on each
  request. It now steps through the sources by index, reads each source's last event and last heartbeat from an index,
  and takes the counts and the longest delay from the newest 5,000 events of each source (migration 0043,
  `service.SOURCE_WINDOW`). A source with more than that shows "5,000 or more (newest counted)", and the answer states
  the window. The figure the console showed as "Events" is therefore no longer a total for a busy source.
- **A first form of the change was slower than it needed to be**: one joined statement was priced high enough by the
  planner to be compiled (JIT), which cost about 200 ms on a 20 ms query. It is one small statement per source now.
- **Right after a tenant's first large load** into a table that already held other large tenants, the same read took
  about 200 ms until the table's statistics were refreshed: the planner took the new tenant for nearly empty. The
  table's statistics are now refreshed after 2% of its rows changed instead of 10% (same migration). This is a property
  of every tenant-scoped query on a shared table, not only this one; the other tables were not changed.
- **The two new indexes did not lower the intake rate** in a second run of the smaller tier (4,723 events/s against
  3,638 before; the difference is run-to-run variation, not a gain).
- **An export of one day is cut at its row limit** at both sizes (events and runs; at the larger size also agents,
  delegations and their history). The bundle says so in `scope.json`; a complete copy of a busy day needs a shorter
  window or several exports. Not changed.
- Decisions did not slow down with the inventory or the event count.

### Sweep of every AI read on the larger tenant

Every `GET /ai/...` route without a path parameter was then timed on the 10,000-agent, 1,000,000-event tenant (median
of three, same machine). Three read every event of the tenant; all the others answered in under 60 ms.

| Read | Before | After | What it did |
|---|---|---|---|
| `GET /ai/rules/evaluate?hours=24` | 1,930 ms | 199 ms | grouped every event by source for the heartbeat check; read its window without a time index |
| `GET /ai/baselines` | 1,811 ms | 165 ms | grouped every event by agent to find each agent's first day; read usage events without an index |
| `GET /ai/vendors` | 868 ms | 134 ms | read its window of events to find the few that name a provider |

Migration 0044 adds four indexes on AI events (by time; by kind and time; by agent and time; by time for events that
name a provider). The heartbeat check and the first-day lookup now step through an index, one probe per source or
agent. No rule, threshold or result changed: the existing tests of the rules and baselines pass unchanged.

Intake with the four additional indexes, on a fresh scratch database, 100,000 events in batches of 2,000, one client:
4,344 and 4,406 events/s before; 4,446, 3,947 and 4,253 after. About 4% lower on average, inside the spread of the runs.

`GET /ai/dependencies` refuses a tenant of this size (422, by design: the view has a node limit). The bodies of
`/ai/vendors` and `/ai/baselines` were 1.5 MB and 0.6 MB at 10,000 agents. Both now return at most `limit` entries
(default 200, up to 5,000) with totals: measured afterwards on the same tenant, `/ai/vendors` 59 KiB in 77 ms and
`/ai/baselines` 173 KiB in 202 ms (619 agents had a record in the window that day). The provider comparison reads at
most 5,000 agents and 2,000 reported pairs; it used to stop there without saying so, and now answers `complete: null`
with `read_limits` when a cap was reached, as it is for this tenant. It is still not paged: beyond 5,000 agents the
comparison is of the first 5,000 by name.

### Decisions from four clients at once, in the same database

`scripts/ai_perf.py --samples 400 --concurrency 4`, run in the scratch database that held the tenants above (about
1.3 million AI events in all). The script makes its own small tenants, so this shows the effect of large shared tables
on concurrent decisions, not of a large inventory.

| Layout | Allowed: p50 / p95 | per second | Denied with an alert: p50 / p95 | per second |
|---|---|---|---|---|
| 1 client | 18.2 / 21.0 ms | 54 | 20.3 / 23.7 ms | 49 |
| 4 threads, one process | 85.3 / 106.7 ms | 46 | 93.0 / 110.8 ms | 42 |
| 4 processes, one tenant | 15.3 / 21.6 ms | 246 | 15.4 / 21.6 ms | 243 |
| 4 processes, four tenants | 13.0 / 18.3 ms | 283 | 14.7 / 20.3 ms | 247 |

Four processes on one tenant do about as much as on four tenants, so the tenant's audit chain was not the limit at
this concurrency. Four threads in one process do no more than one client: one Python process is the limit there, as
in the earlier runs.

### Graph projection of the 10,000-agent tenant

`projection.project_tenant` called once directly for the larger tenant (Neo4j in a container on the same machine), then
again with nothing changed. One run each.

| | Time | Written |
|---|---|---|
| First projection | 13.1 s | 20,342 nodes and 91,300 edges in 99 transactions over 4 sessions |
| Again, nothing changed | 6.3 s | nothing (the comparison alone) |

**Observation:** during the first projection Neo4j reported two lock conflicts between the parallel edge sessions and
the driver retried them; the run finished and no group needed the second pass. This is the case the writer is built
for (`GraphStore.write_groups`: the driver retries, and a group still refused is written again afterwards in one
session), so the result is correct either way; what varies is the time lost to retries. In this synthetic tenant all
10,000 agents link to the same asset, tool and destinations, so the parallel edge groups meet on a few nodes with very
many relationships. A real inventory with shared tools has the same shape. Writing the edges of such nodes in one
session would avoid the retries; it was not attempted, and whether it would be faster was not measured.

### Reads that stopped at a fixed number of rows without saying so

Found by reading every fixed `LIMIT` in the AI queries after the provider comparison turned out to stop at 5,000
agents silently. Three more had the same shape, all fixed:

| Read | What happened above the limit | Now |
|---|---|---|
| Rule evaluation (`rules.evaluate`) | compared events with "the first 5,000 agents" (and destinations, documents, restricted records), in no stated order; an agent beyond them looked absent from the inventory | looks up the names the window's events use, like the alerting path |
| Component view (`supply.view`) | the same for the agents a component names | looks up the named agents |
| Baselines | counts cut at 20,000 agent-days and first days at 5,000 agents; an agent with an unread first day was judged against a history of zeros | says `complete: null` with `read_limits`; such an agent gets "not enough history"; an agent whose days were cut is left out |

Measured effect on the 10,000-agent tenant, one evaluation over the newest 24 hours: before, AI-06 listed 95 events as
"insufficient evidence" only because their agents were beyond the first 5,000 read; after, none. The findings were
the same in both runs. AI-01 alerts were never affected: the alerting path already looked agents up by name.

The remaining fixed limits in `packages/aigov` are histories of one record (500), lists newest-first (200), a
framework version's records (5,000, the import's own cap) and per-account cloud summaries (500). The cloud
account list now says when it holds only the first 500 accounts (`totals.complete`). The latest-review map (1,000) is
bounded by the shipped link list, which is far smaller.

### A tenant with a million decisions

The 1,000-agent tenant was given 1,000,000 synthetic decisions over fourteen days (inserted in the scratch database,
spread evenly over its agents; one in five denied) and every parameterless AI read was timed again. Two were slow,
both for want of an index on the decision time (migration 0049):

| Read | Before | After | What changed |
|---|---|---|---|
| `GET /ai/baselines` | 2,847 ms | 1,251 ms | first decision per agent by stepping an index (761 → 24 ms); the day's reasons and actions by index (445 → 112 ms) |
| `GET /ai/rules/evaluate?hours=24` | 430 ms | 132 ms | the day's decisions by index (312 → 11 ms) |

What is left of the baselines' time, about one second, is counting the million decisions of the fourteen-day window
per agent and day; nothing here avoids that work, and it grows with the decisions in the window. Every other AI read
stayed under 110 ms (the overview 48 ms).

Cost of the two indexes on a decision, one client, 300 samples, two runs each: allowed p50 18.9 to 21.5 ms with them
and 20.7 to 21.6 ms without; denied with an alert 23.1 to 27.1 ms with them and 21.1 to 23.3 ms without. So no
difference for an allowed decision, and perhaps 2 ms more for a denied one, which these few runs do not settle.

### RDF view of the 10,000-agent tenant

One run each, same machine, while other work was running on it.

| | Result |
|---|---|
| `GET /semantic/summary`, `/semantic/validate`, `/semantic/export` | refused in 0.15 to 0.3 s with 413 `export_too_large` (more than 2,000 AI agents), naming the operator script |
| `scripts/rdf_export.py --format nt` | 50 s; 974,207 triples; 181 MiB |
| `scripts/rdf_export.py --validate` | stopped by this measurement after 14 minutes without a verdict |

The request path refuses a tenant of this size by design. The script exports it. Whether the shapes check finishes
for a graph of this size, and how long it takes, is not known: the largest validated graph remains the 489,484
triples above (539 s as a background job), and a background job refuses above 1,000,000 triples, which this tenant is
just under.

Not measured: more than four clients at this size (the machine has four cores, so more clients would measure the
machine), concurrent decisions for one large tenant's own agents, and anything on separate hosts. Right after a tenant's first large load the planner can still choose a poor plan for these
reads until the table's statistics are refreshed (see above).

## What this does not show

- A realistic deployment: clients on other machines, several tenants competing, longer runs, or
  PostgreSQL and Neo4j on their own hosts. The load test is one tenant for 20 s per level.
- Larger datasets. Changes to services and identities and a control-catalogue import still project the
  whole tenant, and a feed import still rematches it. Scoped projection of case, plan and control
  changes has not been timed.
- The full NVD. Matching was measured with 3 synthetic advisories; the product index should keep it
  proportional to the number of matching products, but that was not measured with a large advisory set.
- Disk-bound behaviour: the dataset fits in memory.

## Reproduce the AI scale run

```
createdb acip_scale   # a scratch database owned by the owner role
ACIP_DATABASE_URL=... ACIP_DATABASE_ADMIN_URL=... alembic upgrade head
ACIP_DATABASE_URL=... ACIP_DATABASE_ADMIN_URL=... python scripts/ai_scale_perf.py --tiers 1000:100000,10000:1000000
```

## Reproduce

```bash
createdb -O acip_owner acip_perf          # a scratch database; Neo4j must be running (make neo4j)
export ACIP_DATABASE_URL=postgresql+psycopg://acip_app:acip_app_dev@localhost:5432/acip_perf
export ACIP_DATABASE_ADMIN_URL=postgresql+psycopg://acip_owner:acip_owner_dev@localhost:5432/acip_perf
.venv/bin/python -m alembic upgrade head && make perf
make load-test                            # same variables; uses the tenant with the most assets
```
