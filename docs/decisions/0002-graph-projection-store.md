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
  projector writes only the difference, in one Neo4j transaction per tenant.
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

**Consequences.** One more service to run, secure and monitor. Neo4j is not backed up: it is rebuilt
with `make graph-rebuild`. Bounded neighbourhood queries still issue one statement per hop; native
variable-length path queries and graph algorithms are now possible but not yet used.
