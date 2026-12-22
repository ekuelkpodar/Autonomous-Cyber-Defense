# ADR 0002: Graph projection stored in Neo4j

Status: accepted (2026-12-07), decided by the project owner. Supersedes the first version of this record
(2026-12-06), which kept the projection in PostgreSQL tables because Neo4j could not be tested at the time.

**Context.** The specification's default is a Neo4j tenant-scoped projection, with PostgreSQL canonical
and the graph rebuildable, and it requires that "tenant membership must be enforced on every node/edge
query; use separate graph databases or equivalent tested isolation".

**Decision.** The projection lives in Neo4j 5.26 Community. PostgreSQL stays the only source of truth;
the PostgreSQL tables `graph_nodes` / `graph_edges` are dropped (migration 0002). The API contract
(`/graph/neighborhood`, `/graph/nodes`, `/graph/reconcile`) is unchanged.

- `packages/graph/store.py` is the only module that talks to Neo4j. Every statement is a fixed template.
- The desired graph is still computed from PostgreSQL through the tenant's RLS-scoped connection; the
  projector writes only the difference, in one Neo4j transaction per tenant (amended 2026-12-09, below).
- Each node is `(:Entity:<Label> {tenant_id, node_key, ...})`; relationships use native types and carry
  `tenant_id`. Node properties that are not scalars are kept as a JSON string (`props_json`).

**Tenant isolation.** Neo4j Community has a single database and no row-level security, so the
"separate graph databases" option is not available. Isolation is the "equivalent tested" kind:

- every template binds `tenant_id: $t` on every node and relationship pattern (checked by a test over all
  templates);
- callers cannot supply Cypher; labels and relationship types are placed in templates only from the
  projection's allowlists, and caller-supplied filters are query parameters;
- cross-tenant reads, hostile filter strings and label injection are covered in `tests/test_isolation.py`.

This is weaker than the previous design in one respect: a bug in `store.py`, or a stolen Neo4j credential,
is not caught by a second mechanism the way PostgreSQL RLS catches application bugs. Deployments that need
that guarantee should run one Neo4j database or instance per tenant (Enterprise multi-database, or
separate Community instances); the store is the only place that would change.

**Consistency.** PostgreSQL and Neo4j cannot commit together. The projection job is an idempotent
reconciliation, so either failure order is repaired by replaying it: `test_t08_*` covers "Neo4j written,
PostgreSQL rolled back" and "part of the projection lost". `GET /graph/reconcile` reports drift.
When Neo4j is down the graph endpoints return `503 graph_unavailable` (never an empty graph), readiness
fails, and projection jobs retry with backoff; all other data keeps working.

**Amendment (2026-12-09): large differences are written in bounded transactions.** Measured: one
transaction for a 40,000-asset tenant exceeds Neo4j's transaction memory with a 512 MB heap, and the message
is dead-lettered. A difference of up to 5,000 rows is still one transaction. A larger one (a first
projection, a rebuild, a change of projection version) is written in transactions of 2,000 rows, additions
before removals, and a tenant's graph is cleared in steps of 2,000 nodes. While such a run is in progress,
or after it stops part-way, a reader can see old and new rows together; it never sees less than before
because of the ordering. `GET /graph/reconcile` reports that state as not consistent and a replay repairs
it (`test_large_projection_is_written_in_bounded_transactions_and_a_stop_is_repaired`). Atomicity for large
writes is given up; the alternative was a larger heap per tenant size, which only moves the limit.

**Amendment (2026-12-21, owner decision D-12): the additions of a large write go over several sessions.** A
difference above 5,000 rows is still written in transactions of 2,000 rows, additions before removals. The
additions now use up to `ACIP_GRAPH_WRITE_SESSIONS` sessions (default 4, 1 to 8): first every node batch, then,
once all nodes exist, every edge batch; removals follow in one session, in order. Within the node phase and within
the edge phase the batches are committed in no fixed order, which is what this amendment gives up. What is kept:
a reader never sees less than before, every batch is idempotent, and a stop part-way is reported by reconcile and
repaired by a replay. A batch that Neo4j refuses after the driver's own retries (a lock wait between sessions) is
written again afterwards in one session; if that fails too the projection fails and the message is retried. Since
2026-12-22 only a transient error counts as such a refusal: any other error stops the write at once, the other
sessions take no further batch, and the message is retried, so a fault that will not go away is reported without
first being tried on every batch.
Setting the value to 1 gives the earlier behaviour exactly. Differences up to 5,000 rows are unaffected: one
transaction (`test_large_projection_over_several_sessions_gives_the_same_graph_and_a_stop_is_repaired`).

Since the same date the projection and `GET /graph/reconcile` read the graph in pages of 5,000 nodes (each
with the edges that start at them) instead of one result; reconcile keeps no copy of the graph.

**Consequences.** One more service to run, secure and monitor. Neo4j is not backed up: it is rebuilt
with `make graph-rebuild`. Bounded neighbourhood queries still issue one statement per hop; native
variable-length path queries and graph algorithms are now possible but not yet used.

**Addendum, 2026-12-07: path queries.** `/graph/impact` (business services that declare a direct or
indirect dependency on an asset or service) and `/graph/paths` (shortest declared dependency paths
between two such nodes) run as `shortestPath` / `allShortestPaths` in Neo4j. Two consequences for the
rules above: a shortest-path pattern does not accept a property map, so these templates check the tenant
on every node and relationship of the path in `WHERE` (`PATH_GUARD`) instead of in the pattern; and the
upper bound of a variable-length pattern cannot be a parameter, so it is the literal `MAX_PATH_HOPS` (8)
with the caller's smaller bound as a parameter. Measured once on the 10,000-asset tenant (100 services):
p95 9 ms for impact and 6 ms for paths, single client.

**Addendum, 2026-12-07: scoped projection.** Every node and edge carries `owner`: the id of the asset a
row belongs to, or nothing for tenant-level and reference data (projection version 3.0). `project_tenant`
with `asset_ids` reads from PostgreSQL only rows owned by those assets, reads from Neo4j only nodes and
edges with those owners, and reconciles the two. Shared reference nodes (vulnerabilities, techniques,
countermeasures) are added when a scoped row points at them and removed when nothing points at them any
more. The whole-tenant run is unchanged and remains the repair path; a graph written by an older
projection version is always projected whole. The trade-off: a scoped run is correct only if the caller
names every asset whose rows changed, so callers pass assets only for asset-owned changes
(`enqueue_projection`), and `reconcile` stays a full comparison.

**Addendum, 2026-12-08: more owners.** From projection version 3.2 an owner is either an asset or one
incident, plan, control, obligation or piece of evidence. Such a record owns its own node and the
relationships its table rows state (a case's alerts, a plan's targets, a control's assets and accepted
evidence, an obligation's reviewed controls). A relationship between two owners belongs to the record
whose row it is, not to the asset, so an asset-only run never adds or removes it; callers therefore name
the record and the assets at the other end, which keeps the result independent of the order messages are
handled in. Services, identities and service dependencies still have no owner.

**Addendum, 2026-12-07: redundancy and what a service rests on.** Projection version 3.1 adds `status`
to nodes and `redundant` / `dependency_type` to dependency edges. `/graph/impact` runs its search twice,
the second time refusing to cross a dependency declared redundant, and marks services reached only in
the first search. `/graph/relies-on` lists the services a service declares it depends on, the assets
supporting any of them, and, one hop from each asset, open findings, open alerts and identities declared
as authorized. All of it is what the imported inventory declares; none of it is verified or observed.
