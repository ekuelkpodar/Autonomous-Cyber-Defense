# ADR 0002: Graph projection stored in PostgreSQL for the MVP (Neo4j deferred)

Status: accepted (2026-12-06). Deviation from the specification default.

**Context.** The specification's default is a Neo4j tenant-scoped projection, with PostgreSQL canonical
and the graph rebuildable. It also says to avoid a new infrastructure dependency until it solves an
observed problem, and that tenant membership must be enforced on every node/edge query. Neo4j was not
available in the authoring environment, so it could not have been tested.

**Decision.** Store the projection in two tenant tables (`graph_nodes`, `graph_edges`) with the same RLS
as all tenant data. Expose it only through `packages/graph` (projection, bounded neighbourhood query,
reconcile). The API contract (`/graph/neighborhood`, `/graph/nodes`, `/graph/reconcile`) does not reveal
the store.

**Why.** Tenant isolation of the graph is enforced by the already-tested RLS mechanism rather than by
query discipline in a second database. The MVP's queries are bounded neighbourhoods (≤5 hops, ≤500
edges), which PostgreSQL serves comfortably at fixture scale. Nothing untested is claimed.

**Consequences.** No Cypher, no graph algorithms (centrality, path search). The hop loop issues one
query per hop.

**Revisit when** any of these is observed: bounded queries miss the 2 s p95 target on the 10,000-asset
dataset; a requirement needs path or centrality algorithms; RDF/OWL export needs a native graph store.
Moving to Neo4j then means implementing the same three functions against it and adding an isolation
test suite for that store.
